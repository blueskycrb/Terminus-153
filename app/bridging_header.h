#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Initializes kernel read/write and optionally runs the RemoteCall overlay.
/// Both modes restore their temporary kernel state before reporting success.
void DemoRun(BOOL remoteCall, void (^completion)(BOOL passed));

/// Data-only credential patch: zeros this process's ucred uid/gid fields
/// (uid, ruid, svuid, rgid, svgid) without touching kernel text or page tables.
void RootRun(void (^completion)(BOOL passed));

NS_ASSUME_NONNULL_END
