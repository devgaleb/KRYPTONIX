// KRYPTONIX macOS Endpoint Security integration boundary.
// A production ESF client must be signed, entitled by Apple, user-approved,
// and built/tested on macOS. This file intentionally does not claim to collect
// events or bypass those controls. Use FSEvents only for file-change metadata;
// it is not a substitute for Endpoint Security.
import Foundation
print("KRYPTONIX ESF adapter: NOT ACTIVE")
print("Required: Apple Endpoint Security entitlement, signed host app, user approval,")
print("and a reviewed ESF event client. See docs/PLATFORM_COLLECTORS.md.")
