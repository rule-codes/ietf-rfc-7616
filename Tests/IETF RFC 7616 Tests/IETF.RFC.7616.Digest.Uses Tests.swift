import IETF_RFC_7616
import Testing

@Suite
struct `IETF.RFC.7616.Digest.Uses Tests` {

    static func use(_ nonce: String, _ count: UInt32) -> Digest.Use {
        Digest.Use(nonce: nonce, count: count, cnonce: "c", protection: .authentication)
    }

    @Test
    func `a client counts each nonce from one`() {
        var uses = Digest.Uses()
        let first = uses.next("a")
        #expect(first == 1)
        let second = uses.next("a")
        #expect(second == 2)
        let third = uses.next("b")
        #expect(third == 1)
        uses.forget("a")
        #expect(uses.count(of: "a") == 0)
        let fourth = uses.next("a")
        #expect(fourth == 1)
    }

    @Test
    func `a server refuses a count it has seen`() {
        var uses = Digest.Uses()
        let first = uses.accept(Self.use("a", 0))
        #expect(!first)
        let second = uses.accept(Self.use("a", 1))
        #expect(second)
        let third = uses.accept(Self.use("a", 1))
        #expect(!third)
        let fourth = uses.accept(Self.use("a", 5))
        #expect(fourth)
        let fifth = uses.accept(Self.use("a", 4))
        #expect(!fifth)
        let sixth = uses.accept(Self.use("b", 1))
        #expect(sixth)
    }

    @Test
    func `a nonce that is used up has no next count`() {
        var uses = Digest.Uses()
        let first = uses.accept(Self.use("a", .max))
        #expect(first)
        let second = uses.next("a")
        #expect(second == nil)
    }
}
