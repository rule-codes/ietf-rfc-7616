extension IETF.RFC.`7616`.Digest {

    @frozen public enum Protection: String, Hashable, CaseIterable {
        case authentication = "auth"
        case integrity = "auth-int"
    }
}

extension IETF.RFC.`7616`.Digest.Protection {

    init?(name: String) {
        self.init(rawValue: name.lowercased())
    }
}
