// Reference iOS client for a server running the `app-check` library.
//
// Copy this file into the app. It needs iOS 15+, the App Attest capability on the
// App ID, and nothing outside the SDK.
//
//   let appCheck = AppCheckClient(baseURL: URL(string: "https://api.example.com/app-check")!)
//
//   var request = URLRequest(url: URL(string: "https://api.example.com/api/orders?page=2")!)
//   request.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization") // signed too: set it first
//   request = try await appCheck.authorized(request)   // adds X-App-Check and X-App-Check-Proof
//   let (data, response) = try await URLSession.shared.data(for: request)
//   // On a 401 whose error code starts with "token_", or is "proof_invalid" (the device clock may have
//   // jumped since the last refresh): call invalidateToken(), authorize again, retry once.
//   // Authorize each attempt anew: with `oneTimeProofs`, a resent proof is refused.
//
// Simulator and CI cannot attest. Give debug builds a debug token that the
// development server lists in `debugTokens`, and never ship one in a release build:
//
//   #if DEBUG
//   let provider: AppCheckClient.Provider =
//     ProcessInfo.processInfo.environment["APP_CHECK_DEBUG_TOKEN"].map { .debug(token: $0) } ?? .appAttest
//   #else
//   let provider: AppCheckClient.Provider = .appAttest
//   #endif

import CryptoKit
import DeviceCheck
import Foundation

/// An error answered by the server: `{ "error": { "code": ... } }` with a non-200 status.
public struct AppCheckServerError: Error, Sendable {
  /// The HTTP status.
  public let status: Int
  /// The server's error code, e.g. `unknown_key`.
  public let code: String
}

public enum AppCheckClientError: Error, Sendable {
  /// App Attest is not available here (Simulator, some app extensions, very old devices).
  case unsupportedDevice
  /// A request to authorize has no absolute URL with a host.
  case invalidURL
  /// A request to authorize streams its body (`httpBodyStream`), which cannot be read to sign it:
  /// set `httpBody`, or call `headers(host:method:pathAndQuery:body:authorization:)` with the bytes sent.
  case streamedBody
  /// The server answered with something other than the expected JSON.
  case invalidResponse
}

public actor AppCheckClient {
  /// How the client gets its tokens.
  public enum Provider: Sendable {
    /// App Attest, on a real device.
    case appAttest
    /// A debug token the development server lists in `debugTokens`, where App Attest is unavailable.
    case debug(token: String)
  }

  /// A token exchange answer. `expiresAt - expiresIn` is the server's clock.
  private struct Exchange: Decodable {
    let token: String
    let expiresIn: Double
    let expiresAt: Double
  }

  private struct ChallengeResponse: Decodable {
    let challenge: String
  }

  private struct ErrorResponse: Decodable {
    struct Detail: Decodable { let code: String }
    let error: Detail
  }

  private enum Keys {
    /// A key the server has accepted.
    static let keyId = "app-check.keyId"
    /// A key that was generated but that Apple has not attested yet.
    static let pendingKeyId = "app-check.pendingKeyId"
  }

  /// Refresh this long before the token expires (or halfway through a shorter-lived
  /// token), so requests in flight don't race the expiry.
  private static let refreshMargin: Double = 300

  private let baseURL: URL
  private let provider: Provider
  private let session: URLSession
  private let defaults: UserDefaults
  private let service = DCAppAttestService.shared

  /// The token and the App Attest key it is bound to, captured together so a request is
  /// never signed with a key other than its token's, even while a refresh replaces the key.
  private var token: (value: String, refreshAt: Double, keyId: String?)?
  /// Server clock minus device clock, in seconds. Proof timestamps are in server time.
  private var clockOffset: Double = 0
  private var refreshTask: Task<(value: String, keyId: String?), Error>?

  /// - Parameter baseURL: where the server mounts the exchange routes, e.g. `https://api.example.com/app-check`.
  public init(
    baseURL: URL,
    provider: Provider = .appAttest,
    session: URLSession = .shared,
    defaults: UserDefaults = .standard
  ) {
    self.baseURL = baseURL
    self.provider = provider
    self.session = session
    self.defaults = defaults
  }

  // MARK: - Public API

  /// A valid token, fetched or refreshed as needed. Concurrent callers share one refresh.
  public func currentToken() async throws -> String {
    try await currentTokenAndKey().value
  }

  private func currentTokenAndKey() async throws -> (value: String, keyId: String?) {
    if let token, serverNow() < token.refreshAt { return (token.value, token.keyId) }
    if let refreshTask { return try await refreshTask.value }
    let task = Task { try await self.refresh() }
    refreshTask = task
    defer { refreshTask = nil }
    // The refreshed pair itself, not actor state that may change while this caller waits.
    return try await task.value
  }

  /// Forget the cached token. Call after the API answers 401 with a `token_*` code, then retry once.
  public func invalidateToken() {
    token = nil
  }

  /// The headers to send with one API request: the token, plus a signature by the
  /// device key over the host, method, path, time, a nonce, the body and the
  /// `Authorization` header when the server requires proofs. `authorized(_:)` fills in the
  /// arguments from a `URLRequest`.
  /// - Parameters:
  ///   - host: the host the request goes to, with the port unless it is 80 or 443, e.g. `api.example.com`.
  ///   - pathAndQuery: exactly what goes on the wire, percent-encoded, e.g. `/api/orders?page=2`.
  ///   - authorization: the `Authorization` header the request is sent with, if any.
  public func headers(
    host: String, method: String, pathAndQuery: String, body: Data? = nil, authorization: String? = nil
  ) async throws -> [String: String] {
    let (token, boundKeyId) = try await currentTokenAndKey()
    guard case .appAttest = provider, let keyId = boundKeyId else {
      return ["X-App-Check": token] // debug tokens are not bound to a device key
    }
    let timestamp = Int(serverNow())
    let nonce = Self.base64URL(Data((0..<16).map { _ in UInt8.random(in: .min ... .max) }))
    let digest = Data(SHA256.hash(data: body ?? Data())).base64EncodedString()
    let message = Self.proofMessage(
      host: host, method: method, pathAndQuery: pathAndQuery, timestamp: timestamp, nonce: nonce, bodyDigest: digest,
      authorizationDigest: Self.authorizationDigest(authorization)
    )
    let assertion = try await service.generateAssertion(keyId, clientDataHash: Self.sha256(message))
    return [
      "X-App-Check": token,
      "X-App-Check-Proof": "\(timestamp).\(nonce).\(digest).\(assertion.base64EncodedString())",
    ]
  }

  /// What a request proof signs, as the server's `createProofMessage` builds it. Test vector:
  /// host `API.Example.com:443`, method `post`, path `/api/orders?page=2`, timestamp
  /// 1700000000, nonce `AAECAwQFBgcICQoLDA0ODw`, body `{"item":42}` (digest
  /// `vHlB39UT0/KDXUZX5Su9O9WV3NTPa+Ezu9WqOwubvZg=`), Authorization `Bearer user-token-1`
  /// (digest `5Bfc8FqOuHyHa9m9aSa3A5PjwXvkbBwlirdlZ-OEg-k`) give a message whose SHA-256 is
  /// `db9b4ed9fd398834f357e5e09b557ef63ea0ac266016860593babc2a7de7abad`.
  static func proofMessage(
    host: String, method: String, pathAndQuery: String, timestamp: Int, nonce: String, bodyDigest: String,
    authorizationDigest: String
  ) -> String {
    [
      "app-check-proof:v1", canonicalHost(host), method.uppercased(), pathAndQuery, String(timestamp), nonce, bodyDigest,
      authorizationDigest,
    ].joined(separator: "\n")
  }

  /// The line a proof signs for the `Authorization` header, as the server's `proofAuthorizationDigest`
  /// computes it: base64url (unpadded) SHA-256 of the value without surrounding spaces and tabs; of
  /// zero bytes without the header. Its value for no header is `47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU`.
  static func authorizationDigest(_ authorization: String?) -> String {
    base64URL(sha256((authorization ?? "").trimmingCharacters(in: CharacterSet(charactersIn: " \t"))))
  }

  /// Lower case, no trailing dot, no port when it is 80 or 443: the form the server compares.
  static func canonicalHost(_ host: String) -> String {
    var name = host.lowercased()
    var port: Substring?
    if let colon = name.lastIndex(of: ":"), !name[colon...].contains("]") {
      port = name[name.index(after: colon)...]
      name = String(name[..<colon])
    }
    if name.hasSuffix(".") { name.removeLast() }
    guard let port, !port.isEmpty, port != "80", port != "443" else { return name }
    return "\(name):\(port)"
  }

  /// Returns `request` with the app check headers added. Set the body and the `Authorization`
  /// header on the request before calling this: the proof signs both. (An `Authorization` set
  /// only in the session's configuration is not on the request, and would be signed as absent.)
  /// The URL may be rewritten to the percent-encoding the server sees, so send the returned request.
  public func authorized(_ request: URLRequest) async throws -> URLRequest {
    // A streamed body would be signed as absent, and the server would then refuse the request.
    guard request.httpBodyStream == nil else { throw AppCheckClientError.streamedBody }
    // Without `.` and `..` segments, which servers remove before comparing paths.
    guard let url = request.url?.standardized, var components = URLComponents(url: url, resolvingAgainstBaseURL: true) else {
      throw AppCheckClientError.invalidURL
    }
    // Servers read the path through WHATWG `URL`, which encodes `'` in a query and
    // Foundation does not: encode it here so the signed path is the one received.
    if let query = components.percentEncodedQuery, query.contains("'") {
      components.percentEncodedQuery = query.replacingOccurrences(of: "'", with: "%27")
    }
    var pathAndQuery = components.percentEncodedPath.isEmpty ? "/" : components.percentEncodedPath
    if let query = components.percentEncodedQuery, !query.isEmpty { pathAndQuery += "?\(query)" }
    let target = components.url ?? url
    // `URL.host` is what goes on the wire (punycode for international names); `URLComponents.host` is not.
    guard var host = target.host, !host.isEmpty else { throw AppCheckClientError.invalidURL }
    if host.contains(":"), !host.hasPrefix("[") { host = "[\(host)]" } // IPv6, as in a Host header
    if let port = components.port { host += ":\(port)" }
    var signed = request
    signed.url = target
    let headers = try await headers(
      host: host, method: request.httpMethod ?? "GET", pathAndQuery: pathAndQuery, body: request.httpBody,
      authorization: request.value(forHTTPHeaderField: "Authorization")
    )
    for (name, value) in headers { signed.setValue(value, forHTTPHeaderField: name) }
    return signed
  }

  // MARK: - Token exchange

  /// Gets a new token, and the server's clock from its answer.
  private func refresh() async throws -> (value: String, keyId: String?) {
    let exchange: Exchange
    switch provider {
    case .debug(let debugToken):
      exchange = try await post("debug", ["debugToken": debugToken, "platform": "ios"])
    case .appAttest:
      guard service.isSupported else { throw AppCheckClientError.unsupportedDevice }
      exchange = try await exchangeWithAppAttest()
    }
    clockOffset = (exchange.expiresAt - exchange.expiresIn) - Date().timeIntervalSince1970
    let keyId: String? = if case .appAttest = provider { defaults.string(forKey: Keys.keyId) } else { nil }
    token = (exchange.token, exchange.expiresAt - min(Self.refreshMargin, exchange.expiresIn / 2), keyId)
    return (exchange.token, keyId)
  }

  /// Refreshes with the stored key, or attests a new one when there is none or the server no longer accepts it.
  private func exchangeWithAppAttest() async throws -> Exchange {
    if let keyId = defaults.string(forKey: Keys.keyId) {
      do {
        return try await assertKey(keyId)
      } catch let error as DCError where error.code == .invalidKey {
        // The key did not survive a restore to another device or a reinstall.
        defaults.removeObject(forKey: Keys.keyId)
      } catch let error as AppCheckServerError where error.code == "unknown_key" || error.code == "reattestation_required" {
        // The server no longer knows the key (unused for too long, or its policy changed),
        // or wants it replaced (`ios.reattestAfterSeconds`).
        defaults.removeObject(forKey: Keys.keyId)
      }
    }
    return try await attest()
  }

  /// Exchanges an assertion from an attested key for a token.
  private func assertKey(_ keyId: String) async throws -> Exchange {
    let challenge = try await challenge()
    let assertion = try await service.generateAssertion(keyId, clientDataHash: Self.sha256(challenge))
    return try await post(
      "ios/assert",
      ["keyId": keyId, "challenge": challenge, "assertion": assertion.base64EncodedString()]
    )
  }

  /// Attests a new key. Apple's servers are involved once per key, so back off between failed attempts.
  private func attest() async throws -> Exchange {
    let keyId: String
    if let pending = defaults.string(forKey: Keys.pendingKeyId) {
      keyId = pending
    } else {
      keyId = try await service.generateKey()
      defaults.set(keyId, forKey: Keys.pendingKeyId)
    }

    let challenge = try await challenge()
    let attestation: Data
    do {
      attestation = try await service.attestKey(keyId, clientDataHash: Self.sha256(challenge))
    } catch let error as DCError where error.code == .serverUnavailable {
      throw error // Apple is unreachable or throttling: keep the key and retry with it later.
    } catch {
      defaults.removeObject(forKey: Keys.pendingKeyId) // any other failure: start over with a new key
      throw error
    }

    // A key can be attested only once, so whatever the server answers, it is no longer pending.
    defaults.removeObject(forKey: Keys.pendingKeyId)
    // A lost response costs a resend, not a new key and another call to Apple: the server
    // accepts the attestation again while its challenge is valid (5 minutes by default) and
    // unused, and after that the key is most likely registered (see below).
    let exchange: Exchange
    do {
      exchange = try await withRetries {
        try await self.post(
          "ios/attest",
          ["keyId": keyId, "challenge": challenge, "attestation": attestation.base64EncodedString()]
        )
      }
    } catch let error as AppCheckServerError where error.code == "invalid_challenge" {
      // With `oneTimeChallenges` on, a resend after a lost response finds its challenge used:
      // the server most likely registered the key the first time, so refresh with it. If it
      // did not (the challenge had simply expired), the server answers `unknown_key`.
      defaults.set(keyId, forKey: Keys.keyId)
      do {
        return try await assertKey(keyId)
      } catch let error as AppCheckServerError where error.code == "unknown_key" {
        defaults.removeObject(forKey: Keys.keyId) // not registered after all: the next refresh attests a new key
        throw error
      }
    }
    defaults.set(keyId, forKey: Keys.keyId)
    return exchange
  }

  /// Runs `operation` again after transient failures (network errors, HTTP 429 and 5xx),
  /// waiting 1 s, then 2 s. Any other answer, such as a rejected attestation, is final.
  private func withRetries<T>(attempts: Int = 3, _ operation: () async throws -> T) async throws -> T {
    var attempt = 1
    while true {
      do {
        return try await operation()
      } catch where attempt < attempts && Self.isTransient(error) {
        try await Task.sleep(nanoseconds: UInt64(attempt) * 1_000_000_000)
        attempt += 1
      }
    }
  }

  private static func isTransient(_ error: Error) -> Bool {
    if let error = error as? AppCheckServerError { return error.status == 429 || error.status >= 500 }
    if let error = error as? URLError { return error.code != .cancelled }
    return false
  }

  /// A fresh challenge from the server.
  private func challenge() async throws -> String {
    let response: ChallengeResponse = try await post("challenge", [:])
    return response.challenge
  }

  // MARK: - Helpers

  /// Unix seconds on the server's clock.
  private func serverNow() -> Double {
    Date().timeIntervalSince1970 + clockOffset
  }

  private static func sha256(_ text: String) -> Data {
    Data(SHA256.hash(data: Data(text.utf8)))
  }

  private static func base64URL(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  /// POSTs `body` as JSON to an exchange route. A non-200 answer throws `AppCheckServerError` with the server's error code.
  private func post<Response: Decodable>(_ route: String, _ body: [String: String]) async throws -> Response {
    var url = baseURL
    for component in route.split(separator: "/") { url.appendPathComponent(String(component)) }
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.httpBody = try JSONSerialization.data(withJSONObject: body)

    let (data, response) = try await session.data(for: request)
    guard let http = response as? HTTPURLResponse else { throw AppCheckClientError.invalidResponse }
    guard http.statusCode == 200 else {
      let code = (try? JSONDecoder().decode(ErrorResponse.self, from: data))?.error.code ?? "unknown"
      throw AppCheckServerError(status: http.statusCode, code: code)
    }
    do {
      return try JSONDecoder().decode(Response.self, from: data)
    } catch {
      throw AppCheckClientError.invalidResponse
    }
  }
}
