# Contributor guidance

Use disposable keys and an explicit temporary GnuPG home when testing. Run `swift test` with the full Xcode toolchain. Keep tests independent of Mail, personal keys, and signing credentials. Preserve bounded command output and actionable errors in the bridge and companion.
