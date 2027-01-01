#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Initializes kernel read/write and optionally runs the RemoteCall overlay.
/// Both modes restore their temporary kernel state before reporting success.
void DemoRun(BOOL remoteCall, void (^completion)(BOOL passed));

/// Runs the ROOT probe (default script) through the KRW console.
void RootRun(void (^log)(NSString* line), void (^completion)(BOOL passed));

/// Executes a KRW script (see demo_run.m for the command set). Read-only.
void RootRunScript(NSString* _Nullable script, void (^log)(NSString* line), void (^completion)(BOOL passed));

NS_ASSUME_NONNULL_END
