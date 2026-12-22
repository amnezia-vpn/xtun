
#include "wfp.h"
#include "util/os_error.h"
#include "util/result.h"
#include "xtun.h"

#include <fwpmtypes.h>
#include <winerror.h>

#include <array>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace libxtun::wfp
{
    constexpr UINT32 ENUM_BATCH = 32;

    namespace
    {
        libxtun_error wfpFailure(const Log &log, const char *step, DWORD error)
        {
            log.error("WFP: ", step, " failed: ", osError(error));
            return LIBXTUN_ERR_SYSTEM;
        }

        const char *layerName(const GUID &layer)
        {
            if (::IsEqualGUID(layer, FWPM_LAYER_ALE_AUTH_CONNECT_V4)) {
                return "ALE_AUTH_CONNECT_V4";
            }
            if (::IsEqualGUID(layer, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)) {
                return "ALE_AUTH_RECV_ACCEPT_V4";
            }
            if (::IsEqualGUID(layer, FWPM_LAYER_ALE_AUTH_CONNECT_V6)) {
                return "ALE_AUTH_CONNECT_V6";
            }
            if (::IsEqualGUID(layer, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)) {
                return "ALE_AUTH_RECV_ACCEPT_V6";
            }
            return "unknown layer";
        }

        std::string utf8(const wchar_t *text)
        {
            if (text == nullptr) {
                return {};
            }
            const int size = ::WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
            if (size <= 0) {
                return {};
            }
            std::string result(size, '\0');
            if (::WideCharToMultiByte(CP_UTF8, 0, text, -1, result.data(), size, nullptr, nullptr) != size) {
                return {};
            }
            result.resize(size - 1);
            return result;
        }
    }

    WfpEngine::Transaction::Transaction(WfpEngine &engine) noexcept : m_engine(engine.m_engine), m_log(engine.m_log)
    {
        if (const DWORD result = ::FwpmTransactionBegin(m_engine, 0); result != ERROR_SUCCESS) {
            m_engine = nullptr;
            m_status = wfpFailure(m_log, "begin transaction", result);
        }
    }

    WfpEngine::Transaction::~Transaction()
    {
        if (m_engine != nullptr) {
            ::FwpmTransactionAbort(m_engine);
        }
    }

    libxtun_error WfpEngine::Transaction::commit() noexcept
    {
        if (m_engine == nullptr) {
            return LIBXTUN_ERR_SYSTEM;
        }

        HANDLE engine = std::exchange(m_engine, nullptr);
        if (const DWORD result = ::FwpmTransactionCommit(engine); result != ERROR_SUCCESS) {
            ::FwpmTransactionAbort(engine);
            return wfpFailure(m_log, "commit transaction", result);
        }

        return LIBXTUN_OK;
    }

    WfpEngine::~WfpEngine()
    {
        if (m_engine != nullptr) {
            ::FwpmEngineClose(m_engine);
        }
    }

    ResultXtun<std::unique_ptr<WfpEngine>> WfpEngine::open(const WfpConfig config, const Log &log)
    {
        std::unique_ptr<WfpEngine> self(new WfpEngine(config, log));
        FWPM_SESSION session {};
        session.flags = config.persistent ? 0 : FWPM_SESSION_FLAG_DYNAMIC;
        if (const DWORD result = ::FwpmEngineOpen(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &self->m_engine);
            result != ERROR_SUCCESS) {
            return fail(wfpFailure(log, "open engine", result));
        }

        return std::move(self);
    }

    libxtun_error WfpEngine::addProvider() noexcept
    {
        FWPM_PROVIDER provider {};
        provider.providerKey = m_config.provider;
        provider.displayData.name = const_cast<wchar_t *>(m_config.providerName);
        provider.displayData.description = const_cast<wchar_t *>(m_config.providerDesc);

        const DWORD result = ::FwpmProviderAdd(m_engine, &provider, nullptr);
        if (result == FWP_E_ALREADY_EXISTS) {
            return LIBXTUN_OK;
        }
        if (result != ERROR_SUCCESS) {
            return wfpFailure(m_log, "add provider", result);
        }

        return LIBXTUN_OK;
    }

    libxtun_error WfpEngine::addSublayer() noexcept
    {
        if (!m_config.ownsSublayer) {
            return LIBXTUN_OK;
        }

        FWPM_SUBLAYER sublayer {};
        sublayer.subLayerKey = m_config.sublayer;
        sublayer.providerKey = &m_config.provider;
        sublayer.displayData.name = const_cast<wchar_t *>(m_config.sublayerName);
        sublayer.displayData.description = const_cast<wchar_t *>(m_config.sublayerDesc);
        sublayer.weight = m_config.sublayerWeight;

        const DWORD result = ::FwpmSubLayerAdd(m_engine, &sublayer, nullptr);
        if (result == FWP_E_ALREADY_EXISTS) {
            return checkSublayer();
        }
        if (result != ERROR_SUCCESS) {
            return wfpFailure(m_log, "add sublayer", result);
        }

        return LIBXTUN_OK;
    }

    libxtun_error WfpEngine::checkSublayer(bool allowMissing) noexcept
    {
        FWPM_SUBLAYER *rawSublayer = nullptr;
        const DWORD result = ::FwpmSubLayerGetByKey(m_engine, &m_config.sublayer, &rawSublayer);
        if (result == FWP_E_SUBLAYER_NOT_FOUND && allowMissing) {
            return LIBXTUN_OK;
        }
        if (result != ERROR_SUCCESS) {
            return wfpFailure(m_log, "get sublayer", result);
        }
        const std::unique_ptr<FWPM_SUBLAYER, FwpmMemoryDeleter> sublayer(rawSublayer);

        // Check only the owner. The weight is not compared: when the requested weight is taken,
        // Windows stores another one, for example 0xFFFE instead of 0xFFFF.
        if (!sublayer->providerKey || !::IsEqualGUID(*sublayer->providerKey, m_config.provider)) {
            m_log.error("WFP: sublayer belongs to another provider");
            return LIBXTUN_ERR_SYSTEM;
        }
        return LIBXTUN_OK;
    }

    libxtun_error WfpEngine::addFilter(const GUID &layer, const FWP_ACTION_TYPE action, const UINT8 weight,
                                       std::span<FWPM_FILTER_CONDITION> conditions, const wchar_t *name) noexcept
    {
        FWPM_FILTER filter {};
        filter.layerKey = layer;
        filter.subLayerKey = m_config.sublayer;
        filter.providerKey = &m_config.provider;
        filter.displayData.name = const_cast<wchar_t *>(name);
        filter.action.type = action;
        filter.weight.type = FWP_UINT8;
        filter.weight.uint8 = weight;
        filter.numFilterConditions = static_cast<UINT32>(conditions.size());
        filter.filterCondition = conditions.data();

        if (const DWORD result = ::FwpmFilterAdd(m_engine, &filter, nullptr, nullptr); result != ERROR_SUCCESS) {
            const std::string step = "add filter \"" + utf8(name) + "\" at " + layerName(layer);
            return wfpFailure(m_log, step.c_str(), result);
        }

        return LIBXTUN_OK;
    }

    libxtun_error WfpEngine::permitOwnProcess(const GUID &layer, const UINT8 weight, const wchar_t *name) noexcept
    {
        std::array<wchar_t, MAX_PATH> path {};
        if (::GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())) == 0) {
            m_log.error("WFP: cannot read this program's path to allow its own traffic: ", osError(::GetLastError()));
            return LIBXTUN_ERR_SYSTEM;
        }

        FWP_BYTE_BLOB *rawAppId = nullptr;
        if (const DWORD result = ::FwpmGetAppIdFromFileName(path.data(), &rawAppId); result != ERROR_SUCCESS) {
            m_log.error("WFP: cannot get this program's AppID to allow its own traffic: ", osError(result));
            return LIBXTUN_ERR_SYSTEM;
        }
        const std::unique_ptr<FWP_BYTE_BLOB, FwpmMemoryDeleter> appId(rawAppId);

        FWPM_FILTER_CONDITION condition {};
        condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        condition.matchType = FWP_MATCH_EQUAL;
        condition.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        condition.conditionValue.byteBlob = appId.get();

        return addFilter(layer, FWP_ACTION_PERMIT, weight, std::span(&condition, 1), name);
    }

    ResultXtun<std::vector<FilterInfo>> WfpEngine::getInstalledFilters()
    {
        return getInstalledFilters(m_config.sublayer);
    }

    ResultXtun<std::vector<FilterInfo>> WfpEngine::getInstalledFilters(const GUID &sublayer)
    {
        HANDLE enumHandle = nullptr;
        if (const DWORD result = ::FwpmFilterCreateEnumHandle(m_engine, nullptr, &enumHandle); result != ERROR_SUCCESS) {
            return fail(wfpFailure(m_log, "start reading filters", result));
        }

        std::vector<FilterInfo> filters;
        while (true) {
            FWPM_FILTER **rawEntries = nullptr;
            UINT32 returned = 0;
            if (const DWORD result = ::FwpmFilterEnum(m_engine, enumHandle, ENUM_BATCH, &rawEntries, &returned);
                result != ERROR_SUCCESS) {
                ::FwpmFilterDestroyEnumHandle(m_engine, enumHandle);
                return fail(wfpFailure(m_log, "read filters", result));
            }
            const std::unique_ptr<FWPM_FILTER *[], FwpmMemoryDeleter> entries(rawEntries);
            for (UINT32 at = 0; at < returned; ++at) {
                if (::IsEqualGUID(entries[at]->subLayerKey, sublayer) && entries[at]->providerKey
                    && ::IsEqualGUID(*entries[at]->providerKey, m_config.provider)) {
                    filters.push_back({ entries[at]->filterId, entries[at]->layerKey, entries[at]->action.type });
                }
            }
            if (returned < ENUM_BATCH) {
                break;
            }
        }
        ::FwpmFilterDestroyEnumHandle(m_engine, enumHandle);

        return filters;
    }

    libxtun_error WfpEngine::deleteFilters()
    {
        return deleteFilters(m_config.sublayer);
    }

    libxtun_error WfpEngine::deleteFilters(const GUID &sublayer)
    {
        const auto filters = getInstalledFilters(sublayer);
        if (!filters) {
            return filters.error();
        }

        for (const FilterInfo &filter : filters.value()) {
            const DWORD result = ::FwpmFilterDeleteById(m_engine, filter.id);
            if (result != ERROR_SUCCESS && result != FWP_E_FILTER_NOT_FOUND) {
                return wfpFailure(m_log, "delete filter", result);
            }
        }
        return LIBXTUN_OK;
    }

    libxtun_error WfpEngine::cleanup()
    {
        Transaction transaction(*this);
        if (transaction.status() != LIBXTUN_OK) {
            return transaction.status();
        }
        if (m_config.ownsSublayer) {
            if (const auto result = checkSublayer(true); result != LIBXTUN_OK) {
                return result;
            }
        }
        if (const auto result = deleteFilters(); result != LIBXTUN_OK) {
            return result;
        }
        if (m_config.ownsSublayer) {
            const DWORD result = ::FwpmSubLayerDeleteByKey(m_engine, &m_config.sublayer);
            // HARD filters or driver filters may still need this sublayer.
            if (result != ERROR_SUCCESS && result != FWP_E_SUBLAYER_NOT_FOUND && result != FWP_E_IN_USE) {
                return wfpFailure(m_log, "delete sublayer", result);
            }
        }
        const DWORD providerResult = ::FwpmProviderDeleteByKey(m_engine, &m_config.provider);
        if (providerResult != ERROR_SUCCESS && providerResult != FWP_E_PROVIDER_NOT_FOUND
            && providerResult != FWP_E_IN_USE) {
            return wfpFailure(m_log, "delete provider", providerResult);
        }
        return transaction.commit();
    }
}
