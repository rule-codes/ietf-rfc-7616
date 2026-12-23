extension IETF.RFC.`7616`.Digest {

    @frozen public struct Hash: Sendable {

        public let name: IETF.RFC.`9110`.Token

        let function: @Sendable ([UInt8]) -> [UInt8]

        public init(_ name: IETF.RFC.`9110`.Token, _ function: @escaping @Sendable ([UInt8]) -> [UInt8]) {
            self.name = name
            self.function = function
        }
    }
}

extension IETF.RFC.`7616`.Digest.Hash {

    public func username(_ username: String, realm: String) -> String {
        hex("\(username):\(realm)")
    }

    func computes(_ algorithm: IETF.RFC.`7616`.Digest.Algorithm) -> Bool {
        IETF.RFC.`7616`.Digest.Algorithm(hash: name) == IETF.RFC.`7616`.Digest.Algorithm(hash: algorithm.hash)
    }

    func hex(_ text: String) -> String {
        hex(Array(text.utf8))
    }

    func hex(_ bytes: [UInt8]) -> String {
        let digits = Array("0123456789abcdef".utf8)
        let digest = function(bytes)
        var result: [UInt8] = []
        result.reserveCapacity(digest.count * 2)
        for byte in digest {
            result.append(digits[Int(byte >> 4)])
            result.append(digits[Int(byte & 0x0F)])
        }
        return String(decoding: result, as: UTF8.self)
    }
}
