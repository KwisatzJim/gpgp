import Darwin
import Foundation
import XCTest
@testable import GPGPCore

final class KeyringCommandTests: XCTestCase {
    func testReadsBothStreamsAndRetainsOnlyDiagnosticPrefix() throws {
        let result = try KeyringCatalog.command("/bin/sh", ["-c", """
            /usr/bin/head -c 131072 /dev/zero
            printf 'first diagnostic\n' >&2
            /usr/bin/head -c 131072 /dev/zero >&2
            exit 7
            """])
        XCTAssertEqual(result.status, 7)
        XCTAssertEqual(result.output.utf8.count, 131_072)
        XCTAssertEqual(result.error.utf8.count, 2_000)
        XCTAssertTrue(result.error.hasPrefix("first diagnostic\n"))
    }

    func testPreservesArgumentsAndEnvironmentWithNullInput() throws {
        let path = try XCTUnwrap(ProcessInfo.processInfo.environment["PATH"])
        let argument = "literal argument; \nsecond line"
        let result = try KeyringCatalog.command("/bin/sh", ["-c", """
            if IFS= read -r input; then exit 8; fi
            printf '%s\n%s' "$1" "$PATH"
            """, "fixture", argument])
        XCTAssertEqual(result.status, 0)
        XCTAssertEqual(result.output, argument + "\n" + path)
    }

    func testAcceptsOutputExactlyAtTheLimit() throws {
        let result = try KeyringCatalog.command("/usr/bin/head", ["-c", "5242880", "/dev/zero"])
        XCTAssertEqual(result.status, 0)
        XCTAssertEqual(result.output.utf8.count, 5 * 1024 * 1024)
        XCTAssertEqual(result.error, "")
    }

    func testStopsAndReapsOutputFloodInEitherStream() throws {
        try withPIDFile { pidFile in
            for redirect in ["", " >&2"] {
                let script = "printf '%s' \"$$\" > \"$1\"; exec /usr/bin/yes fixture" + redirect
                XCTAssertThrowsError(try KeyringCatalog.command("/bin/sh", ["-c", script, "fixture", pidFile.path], timeout: 10)) {
                    XCTAssertEqual($0.localizedDescription, "GnuPG returned too much key metadata.")
                }
                try assertReaped(pidFile)
            }
        }
    }

    func testDeadlineReapsAChildThatIgnoresTermination() throws {
        try withPIDFile { pidFile in
            let script = "trap '' TERM; printf '%s' \"$$\" > \"$1\"; exec /bin/sleep 10"
            let started = DispatchTime.now()
            XCTAssertThrowsError(try KeyringCatalog.command("/bin/sh", ["-c", script, "fixture", pidFile.path], timeout: 0.5)) {
                XCTAssertEqual($0.localizedDescription, "GnuPG did not finish in time.")
            }
            XCTAssertLessThan(Double(DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1e9, 5)
            try assertReaped(pidFile)
        }
    }

    func testExitedCommandDoesNotWaitForAnInheritedPipe() throws {
        let started = DispatchTime.now()
        let result = try KeyringCatalog.command("/bin/sh", ["-c", """
            /bin/sleep 3 &
            printf 'parent output'
            printf 'parent diagnostic' >&2
            exit 9
            """], timeout: 2)
        XCTAssertEqual(result.status, 9)
        XCTAssertEqual(result.output, "parent output")
        XCTAssertEqual(result.error, "parent diagnostic")
        XCTAssertLessThan(Double(DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1e9, 2)
    }

    private func withPIDFile(_ body: (URL) throws -> Void) throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        try body(folder.appendingPathComponent("fixture.pid"))
    }

    private func assertReaped(_ pidFile: URL, file: StaticString = #filePath, line: UInt = #line) throws {
        let pid = try XCTUnwrap(Int32(String(contentsOf: pidFile, encoding: .utf8)), file: file, line: line)
        XCTAssertGreaterThan(pid, 0, file: file, line: line)
        let result = Darwin.kill(pid, 0)
        let error = errno
        XCTAssertEqual(result, -1, file: file, line: line)
        XCTAssertEqual(error, ESRCH, file: file, line: line)
    }
}
