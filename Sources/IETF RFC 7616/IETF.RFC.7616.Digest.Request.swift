extension IETF.RFC.`7616`.Digest {

    @frozen public struct Request: Hashable {

        public let method: String

        public let target: String

        public let body: [UInt8]?

        public init(method: String, target: String, body: [UInt8]? = nil) {
            self.method = method
            self.target = target
            self.body = body
        }
    }
}
