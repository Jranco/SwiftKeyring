# FileShareDemo

A small iOS app that uses SwiftKeyring to encrypt a file for another person
with their public keys.

What it shows, in order:

1. **Create keys.** Alice and Bob each get a P-256 + ML-KEM-768 identity in
   the Secure Enclave (`createKey`).
2. **Share a public key.** Bob's key-share QR code is shown; "Alice scans
   Bob's code" feeds the same bytes into `importKeyShareQRCode`, which checks
   both keys and saves Bob as Alice's contact.
3. **Encrypt a file.** Alice picks any file. Its name and contents are
   encrypted to Bob's public keys with `encrypt(_:using:to:)` and saved as a
   `.skfile` you can send with the share sheet.
4. **Decrypt it.** Bob opens the file with `decrypt(_:using:)` and can preview
   it. Eve, with her own keys, fails.

All three people are separate keyrings on the same device (different Keychain
service names), so one phone is enough.

## Run it

Needs Xcode 26 and a **real iPhone or iPad on iOS 26**. The Simulator has no
Secure Enclave, so creating keys fails there.

1. Open `FileShareDemo.xcodeproj` in this folder. It already links the
   SwiftKeyring package from two folders up (`../..`).
2. Select the **FileShareDemo** target › **Signing & Capabilities** and pick
   your team. Change the bundle identifier if Xcode reports it's taken.
3. Select your device and run.

No extra capabilities are needed: no iCloud, Sign in with Apple or App Attest.

## Demo limits

- The whole file is read into memory, so keep it to a few MB.
- The file is encrypted to one device's keys. A person with several devices
  would need one copy per device (or the account-key design).
- The sender doesn't sign the file, so Bob can't prove to anyone else that
  Alice sent it.
