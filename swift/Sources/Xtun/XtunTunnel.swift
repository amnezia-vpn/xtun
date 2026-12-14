internal import CXtun
import Foundation

public final class XtunTunnel: @unchecked Sendable {
    public enum LogLevel: Sendable, Equatable {
        case error
        case warning
        case info
        case unknown(Int32)

        init(_ raw: Int32) {
            switch raw {
            case Int32(LIBXTUN_LOG_ERROR.rawValue): self = .error
            case Int32(LIBXTUN_LOG_WARNING.rawValue): self = .warning
            case Int32(LIBXTUN_LOG_INFO.rawValue): self = .info
            default: self = .unknown(raw)
            }
        }
    }

    public typealias TunFactory =
        @Sendable (_ dns: [String], _ includeRoutes: [String], _ excludeRoutes: [String], _ mtu: Int32) throws -> Int32
    public typealias LogHandler = @Sendable (_ level: LogLevel, _ line: String) -> Void

    private let raw: UnsafeMutablePointer<libxtun_tunnel>
    private let factory: TunFactory
    private let onLog: LogHandler?

    public init(ifAddrs: [String], dns: [String], factory: @escaping TunFactory, onLog: LogHandler? = nil) throws {
        self.factory = factory
        self.onLog = onLog
        raw = .allocate(capacity: 1)
        raw.initialize(to: libxtun_tunnel())

        let priv = Unmanaged.passUnretained(self).toOpaque()

        try withCStringArray(ifAddrs) { ifaddrsPtrs in
            try withCStringArray(dns) { dnsPtrs in
                var tf = libxtun_tunfactory()
                tf.size = MemoryLayout<libxtun_tunfactory>.size
                tf.factory_priv = priv
                tf.factory_func = { dns, includeRoutes, excludeRoutes, mtu, priv in 
                    return Unmanaged<XtunTunnel>.fromOpaque(priv!)._withUnsafeGuaranteedRef {
                        (try? $0.factory(stringArray(dns), stringArray(includeRoutes), stringArray(excludeRoutes), mtu)) ?? -1
                    }
                }
                tf.loghandler = { level, str, priv in
                    guard let str else { return }
                    Unmanaged<XtunTunnel>.fromOpaque(priv!)._withUnsafeGuaranteedRef {
                        $0.onLog?(LogLevel(level), String(cString: str))
                    }
                }
                tf.loghandler_priv = priv
                tf.if_addrs = ifaddrsPtrs
                tf.dns = dnsPtrs
                try XtunError.check(libxtun_tunnel_new_from_tunfactory(raw, &tf))
            }
        }
    }

    public func attach(_ proxy: XtunProxy) throws {
        try XtunError.check(libxtun_tunnel_attach_proxy(raw, proxy.raw))
    }

    public func detach(_ proxy: XtunProxy) {
        libxtun_tunnel_detach_proxy(raw, proxy.raw)
    }

    public func networkChanged() {
        libxtun_tunnel_network_changed(raw)
    }

    deinit {
        libxtun_tunnel_free(raw)
        raw.deinitialize(count: 1)
        raw.deallocate()
    }
}
