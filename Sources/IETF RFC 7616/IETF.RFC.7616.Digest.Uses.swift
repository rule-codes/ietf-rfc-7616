extension IETF.RFC.`7616`.Digest {

    @frozen public struct Uses: Hashable {

        private var counts: [String: UInt32] = [:]

        public init() {}
    }
}

extension IETF.RFC.`7616`.Digest.Uses {

    public func count(of nonce: String) -> UInt32 {
        counts[nonce] ?? 0
    }

    public mutating func next(_ nonce: String) -> UInt32? {
        let (count, overflow) = count(of: nonce).addingReportingOverflow(1)
        guard !overflow else { return nil }
        counts[nonce] = count
        return count
    }

    public mutating func accept(_ use: IETF.RFC.`7616`.Digest.Use) -> Bool {
        guard use.count > count(of: use.nonce) else { return false }
        counts[use.nonce] = use.count
        return true
    }

    public mutating func forget(_ nonce: String) {
        counts[nonce] = nil
    }
}
