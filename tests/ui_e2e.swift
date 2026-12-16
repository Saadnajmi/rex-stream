import ApplicationServices
import CoreGraphics
import Foundation

// Real macOS UI E2E test for RexScreen.app:
// - Launches the app, captures screenshots
// - Finds "Toggle Sidebar" via AXUIElement and sends REAL CGEvent mouse clicks
// - Asserts sidebar actually collapses and re-expands on single click (catches NSToolbar click-stealing!)

func fail(_ msg: String) -> Never {
    fputs("UI_E2E_FAIL: \(msg)\n", stderr)
    exit(1)
}

func axString(_ el: AXUIElement, _ attr: String) -> String {
    var val: AnyObject?
    if AXUIElementCopyAttributeValue(el, attr as CFString, &val) == .success, let s = val as? String {
        return s
    }
    return ""
}

func axChildren(_ el: AXUIElement) -> [AXUIElement] {
    var val: AnyObject?
    if AXUIElementCopyAttributeValue(el, kAXChildrenAttribute as CFString, &val) == .success,
       let arr = val as? [AXUIElement] {
        return arr
    }
    return []
}

func axFrame(_ el: AXUIElement) -> CGRect? {
    var posVal: AnyObject?
    var sizeVal: AnyObject?
    guard AXUIElementCopyAttributeValue(el, kAXPositionAttribute as CFString, &posVal) == .success,
          AXUIElementCopyAttributeValue(el, kAXSizeAttribute as CFString, &sizeVal) == .success,
          let pv = posVal, let sv = sizeVal else { return nil }
    var pt = CGPoint.zero
    var sz = CGSize.zero
    guard AXValueGetValue(pv as! AXValue, .cgPoint, &pt),
          AXValueGetValue(sv as! AXValue, .cgSize, &sz) else { return nil }
    return CGRect(origin: pt, size: sz)
}

func walkAX(_ root: AXUIElement, visit: (AXUIElement) -> Void) {
    visit(root)
    for child in axChildren(root) {
        walkAX(child, visit: visit)
    }
}

func findToggleSidebarButton(_ appEl: AXUIElement) -> (AXUIElement, CGRect)? {
    var found: (AXUIElement, CGRect)? = nil
    walkAX(appEl) { el in
        if found != nil { return }
        let role = axString(el, kAXRoleAttribute)
        let desc = axString(el, kAXDescriptionAttribute)
        let help = axString(el, kAXHelpAttribute)
        let title = axString(el, kAXTitleAttribute)
        if role == "AXButton" && (desc == "Toggle Sidebar" || help == "Toggle Sidebar" || title == "Toggle Sidebar") {
            if let f = axFrame(el), f.width > 4, f.height > 4 {
                found = (el, f)
            }
        }
    }
    return found
}

func hasSidebarHeaderText(_ appEl: AXUIElement) -> Bool {
    var seen = false
    walkAX(appEl) { el in
        if seen { return }
        let val = axString(el, kAXValueAttribute)
        let title = axString(el, kAXTitleAttribute)
        if val == "Rex Hosts" || title == "Rex Hosts" {
            seen = true
        }
    }
    return seen
}

func realMouseClick(at pt: CGPoint) {
    CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: pt, mouseButton: .left)?.post(tap: .cghidEventTap)
    usleep(40_000)
    CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: pt, mouseButton: .left)?.post(tap: .cghidEventTap)
    usleep(40_000)
    CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: pt, mouseButton: .left)?.post(tap: .cghidEventTap)
}

func findRexScreenWindow(pid: pid_t) -> (wid: Int, bounds: CGRect)? {
    guard let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] else { return nil }
    for w in list {
        let ownerPID = w[kCGWindowOwnerPID as String] as? Int32 ?? 0
        let layer = w[kCGWindowLayer as String] as? Int ?? -1
        if ownerPID == pid && layer == 0,
           let b = w[kCGWindowBounds as String] as? [String: Any],
           let x = b["X"] as? Double, let y = b["Y"] as? Double,
           let width = b["Width"] as? Double, let height = b["Height"] as? Double,
           height > 200 {
            let wid = w[kCGWindowNumber as String] as? Int ?? 0
            return (wid, CGRect(x: x, y: y, width: width, height: height))
        }
    }
    return nil
}

func captureWindow(wid: Int, to path: String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
    p.arguments = ["-x", "-o", "-l", "\(wid)", path]
    try? p.run()
    p.waitUntilExit()
}

@main
struct UIE2EMain {
    static func main() {
        let appPath = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "/tmp/RexScreen.app"
        let outDir = CommandLine.arguments.count > 2 ? CommandLine.arguments[2] : "/tmp"

        guard AXIsProcessTrusted() else {
            fail("Accessibility (AXIsProcessTrusted) is required to run real-click UI E2E tests.")
        }

        // Launch fresh RexScreen.app
        let killP = Process()
        killP.executableURL = URL(fileURLWithPath: "/usr/bin/pkill")
        killP.arguments = ["-x", "RexScreen"]
        try? killP.run(); killP.waitUntilExit()
        usleep(300_000)

        let openP = Process()
        openP.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        openP.arguments = ["-n", appPath]
        try! openP.run(); openP.waitUntilExit()

        // Wait for PID + window
        var targetPID: pid_t = 0
        var winInfo: (wid: Int, bounds: CGRect)? = nil
        for _ in 0..<25 {
            usleep(200_000)
            let pg = Process()
            pg.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
            pg.arguments = ["-x", "RexScreen"]
            let pipe = Pipe(); pg.standardOutput = pipe
            try? pg.run(); pg.waitUntilExit()
            if let s = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "\n").last,
               let pid = Int32(s) {
                targetPID = pid
                if let wi = findRexScreenWindow(pid: pid) {
                    winInfo = wi
                    break
                }
            }
        }
        guard targetPID > 0, let wi = winInfo else {
            fail("RexScreen.app did not open an on-screen window")
        }
        let appEl = AXUIElementCreateApplication(targetPID)
        usleep(500_000)

        // 1. Verify initial OPEN state + screenshot
        guard hasSidebarHeaderText(appEl) else {
            fail("Expected sidebar ('Rex Hosts') visible on launch")
        }
        captureWindow(wid: wi.wid, to: "\(outDir)/rexscreen_ui_01_open.png")
        print("PASS [1/4] Launched RexScreen (pid=\(targetPID), wid=\(wi.wid)) with sidebar visible")

        // 2. Real mouse click on "Toggle Sidebar" -> must collapse on FIRST click!
        guard let (_, btnFrame1) = findToggleSidebarButton(appEl) else {
            fail("Could not find 'Toggle Sidebar' button via AXUIElement")
        }
        let clickPt1 = CGPoint(x: btnFrame1.midX, y: btnFrame1.midY)
        realMouseClick(at: clickPt1)
        usleep(450_000)

        if hasSidebarHeaderText(appEl) {
            captureWindow(wid: wi.wid, to: "\(outDir)/rexscreen_ui_02_collapsed.png")
            fail("Single mouse click at \(clickPt1) did NOT collapse sidebar (click was swallowed!)")
        }
        captureWindow(wid: wi.wid, to: "\(outDir)/rexscreen_ui_02_collapsed.png")
        print("PASS [2/4] Single real mouse click at (\(Int(clickPt1.x)), \(Int(clickPt1.y))) collapsed sidebar")

        // 3. Real mouse click on "Toggle Sidebar" in collapsed header -> must re-expand on FIRST click!
        guard let (_, btnFrame2) = findToggleSidebarButton(appEl) else {
            fail("Could not find 'Toggle Sidebar' button in collapsed header")
        }
        let clickPt2 = CGPoint(x: btnFrame2.midX, y: btnFrame2.midY)
        realMouseClick(at: clickPt2)
        usleep(450_000)

        guard hasSidebarHeaderText(appEl) else {
            captureWindow(wid: wi.wid, to: "\(outDir)/rexscreen_ui_03_reopened.png")
            fail("Single mouse click at \(clickPt2) did NOT re-expand sidebar")
        }
        captureWindow(wid: wi.wid, to: "\(outDir)/rexscreen_ui_03_reopened.png")
        print("PASS [3/4] Single real mouse click at (\(Int(clickPt2.x)), \(Int(clickPt2.y))) re-expanded sidebar")

        // 4. Verify window height did not grow/shrink across toggle
        guard let wiAfter = findRexScreenWindow(pid: targetPID) else {
            fail("Window disappeared after toggle")
        }
        if abs(wiAfter.bounds.height - wi.bounds.height) > 2.5 {
            fail("Window height changed across sidebar toggle: \(wi.bounds.height) -> \(wiAfter.bounds.height)")
        }
        print("PASS [4/4] Window height stayed locked (\(Int(wi.bounds.height))pt) and 3 screenshots saved to \(outDir)/rexscreen_ui_*.png")
    }
}
