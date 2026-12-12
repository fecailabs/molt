# Java

Handles Launch4j, JSmooth, exe4j and WinRun4J launchers.

- An embedded JAR (ZIP appended to the executable) is written to
  `<name>.jar`. Otherwise molt looks for a JAR with a `Main-Class` in the
  application folder, `lib/`, `jar/` or `app/`; with several, the one named
  like the executable wins.
- The minimum Java release comes from the main class file version and is
  shown in the plan (`Java 17 or newer`).
- `Class-Path` entries cause the whole application folder to be copied.
- JavaFX use is reported; the JVM must provide OpenJFX.
- Declined when the JAR carries JNI `.dll` files without matching `.so`
  files.
- `MOLT_JAVA` overrides the `java` binary.
