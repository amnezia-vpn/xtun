#include "xtun.h"
#include "xtun.hpp"
#include <cassert>
#include <gtest/gtest.h>

int libxtun_proxy_new(struct libxtun_proxy *proxy, enum libxtun_proxy_proto proto, const char *conf,
                      const struct libxtun_proxy_opts *opts)
{
    proxy->handle = new int { 0x7AFAFAFA };
    return 0;
}
void libxtun_proxy_free(struct libxtun_proxy *proxy)
{
    EXPECT_NE(proxy, nullptr) << "libxtun_proxy_free: proxy is null";
    EXPECT_NE(proxy->handle, nullptr) << "libxtun_proxy_free: proxy->handle is null";
    delete reinterpret_cast<int *>(proxy->handle);
}

struct FakeTunnel
{
    void *attachedProxy = nullptr;
    void (*loghandler)(int level, const char *message, void *priv) = nullptr;
    void *loghandlerPriv = nullptr;
};
int libxtun_tunnel_new(struct libxtun_tunnel *tun, const struct libxtun_tunnel_opts *opts)
{
    auto *instance = new FakeTunnel {};
    instance->loghandler = opts->loghandler;
    instance->loghandlerPriv = opts->loghandler_priv;
    tun->handle = instance;
    if (opts->loghandler != nullptr) {
        opts->loghandler(LIBXTUN_LOG_INFO, "tunnel created", opts->loghandler_priv);
    }
    return 0;
}
int libxtun_tunnel_new_from_tunfactory(struct libxtun_tunnel *tun, struct libxtun_tunfactory *factory)
{
    tun->handle = new FakeTunnel {};
    return 0;
}
void libxtun_tunnel_free(struct libxtun_tunnel *tun)
{
    EXPECT_NE(tun, nullptr) << "libxtun_tunnel_free: tun is null";
    EXPECT_NE(tun->handle, nullptr) << "libxtun_tunnel_free: tun->handle is null";
    auto *instance = reinterpret_cast<FakeTunnel *>(tun->handle);
    if (instance != nullptr && instance->loghandler != nullptr) {
        instance->loghandler(LIBXTUN_LOG_INFO, "tunnel freed", instance->loghandlerPriv);
    }
    delete instance;
}
int libxtun_tunnel_attach_proxy(struct libxtun_tunnel *tun, struct libxtun_proxy *proxy)
{
    EXPECT_NE(tun, nullptr) << "libxtun_tunnel_attach_proxy: tun is null";
    EXPECT_NE(proxy, nullptr) << "libxtun_tunnel_attach_proxy: proxy is null";
    EXPECT_NE(tun->handle, nullptr) << "libxtun_tunnel_attach_proxy: tun->handle is null";
    if (tun == nullptr || proxy == nullptr || tun->handle == nullptr) {
        return LIBXTUN_ERR_INVALID_ARGS;
    }

    auto *instance = reinterpret_cast<FakeTunnel *>(tun->handle);
    instance->attachedProxy = proxy;
    return 0;
}
void libxtun_tunnel_detach_proxy(struct libxtun_tunnel *tun, struct libxtun_proxy *proxy)
{
    EXPECT_NE(tun, nullptr) << "libxtun_tunnel_detach_proxy: tun is null";
    EXPECT_NE(proxy, nullptr) << "libxtun_tunnel_detach_proxy: proxy is null";
    EXPECT_NE(tun->handle, nullptr) << "libxtun_tunnel_detach_proxy: tun->handle is null";

    auto *instance = reinterpret_cast<FakeTunnel *>(tun->handle);
    EXPECT_EQ(instance->attachedProxy, proxy);
    instance->attachedProxy = nullptr;
}

TEST(Fakextun, Lifecycle)
{
    auto resTun = xtun::TunnelBuilder().build();
    EXPECT_TRUE(std::holds_alternative<xtun::Tunnel>(resTun)) << "Tunnel build failed with " << std::get<int>(resTun);
    auto &tun = std::get<xtun::Tunnel>(resTun);

    auto resProxy = xtun::ProxyBuilder().build(LIBXTUN_PROXY_PROTO_AWG, "");
    EXPECT_TRUE(std::holds_alternative<xtun::Proxy>(resProxy)) << "Proxy build failed with " << std::get<int>(resProxy);
    auto &proxy = std::get<xtun::Proxy>(resProxy);

    EXPECT_EQ(tun.attachProxy(proxy), 0);
    tun.detachProxy(proxy);
}

TEST(Fakextun, EachTunnelLogsToItsOwnHandlerUntilFreed)
{
    std::vector<std::string> linesA;
    std::vector<std::string> linesB;
    xtun::TunnelBuilder builder;
    {
        builder.withLogHandler([&linesA](int level, std::string text) {
            if (level == LIBXTUN_LOG_INFO) {
                linesA.push_back(text);
            }
        });
        auto a = std::get<xtun::Tunnel>(builder.build());

        builder.withLogHandler([&linesB](int level, std::string text) {
            if (level == LIBXTUN_LOG_INFO) {
                linesB.push_back(text);
            }
        });
        auto b = std::get<xtun::Tunnel>(builder.build());

        a = std::move(b);
        EXPECT_EQ(linesA, (std::vector<std::string> { "tunnel created", "tunnel freed" }));
        EXPECT_EQ(linesB, (std::vector<std::string> { "tunnel created" }));
    }
    EXPECT_EQ(linesB, (std::vector<std::string> { "tunnel created", "tunnel freed" }));
}
