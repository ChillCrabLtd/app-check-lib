---
layout: home

hero:
  name: '@chillcrab/app-check'
  text: Only your real app gets in
  tagline: Verify that every API request comes from your genuine iOS or Android app, running on a real device. Apple App Attest, Google Play Integrity and Android key attestation behind one small Node.js library.
  image:
    src: /favicon.svg
    alt: app-check
  actions:
    - theme: brand
      text: How it works
      link: /guide/how-it-works
    - theme: alt
      text: Getting started
      link: /guide/getting-started
    - theme: alt
      text: Skill for AI agents
      link: /guide/ai-agents

features:
  - icon: 🍎
    title: iOS App Attest
    details: The Secure Enclave proves that requests come from your app, signed by your team, on a genuine Apple device.
    link: /guide/ios
  - icon: 🤖
    title: Play Integrity or key attestation
    details: Google Play vouches for the app and the device, or the device's own secure hardware does, without Google Play.
    link: /guide/android
  - icon: ⚡
    title: Cheap on every request
    details: The device attests once. After that, each request costs one token check and one signature check, with no storage and no network call.
    link: /guide/backend
  - icon: 🔏
    title: Tokens that cannot be copied
    details: Each request is signed by a key that never leaves the device's hardware, so a token taken off the device is useless.
    link: /guide/how-it-works#step-3-every-api-request-is-signed
  - icon: 🧩
    title: Any framework, any runtime
    details: Node.js 26 or Cloudflare Workers. node:http, Express, Hono or anything else. No runtime dependencies.
    link: /guide/backend#mount-the-exchange-routes
  - icon: 🧭
    title: Safe rollout
    details: Start in log-only mode, see which app versions pass, then enforce. Every decision is reported to your logs.
    link: /guide/production
---
