# ietf-rfc-7616

An independent implementation of IETF RFC 7616. Not affiliated with, endorsed by or certified by the IETF.

RFC 7616: HTTP Digest Access Authentication.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Only this package's own tests cover it: no public test program and no public test data does.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-7616", branch: "main")`
- `.product(name: "IETF RFC 7616", package: "ietf-rfc-7616")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 7616` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_7616

- `IETF.RFC.7616` (enum)
- `IETF.RFC.7616.Digest` (enum)
- `IETF.RFC.7616.Digest.Algorithm` (struct)
- `IETF.RFC.7616.Digest.Challenge` (struct)
- `IETF.RFC.7616.Digest.Credentials` (struct)
- `IETF.RFC.7616.Digest.Error` (enum)
- `IETF.RFC.7616.Digest.Hash` (struct)
- `IETF.RFC.7616.Digest.Info` (struct)
- `IETF.RFC.7616.Digest.Parameter` (enum)
- `IETF.RFC.7616.Digest.Protection` (enum)
- `IETF.RFC.7616.Digest.Request` (struct)
- `IETF.RFC.7616.Digest.Secret` (struct)
- `IETF.RFC.7616.Digest.Use` (struct)
- `IETF.RFC.7616.Digest.Username` (enum)
- `IETF.RFC.7616.Digest.Uses` (struct)

## Notice

The notices of third-party material are in [NOTICE.md](NOTICE.md).
