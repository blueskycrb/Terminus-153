#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Initializes kernel read/write and optionally runs the RemoteCall overlay.
/// Both modes restore their temporary kernel state before reporting success.
void DemoRun(BOOL remoteCall, void (^completion)(BOOL passed));

/// Data-only credential patch. Logs every step through `log` and zeros this
/// process's ucred uid/gid fields through the ANE hardware write primitive.
void RootRun(void (^log)(NSString* line), void (^completion)(BOOL passed));

NS_ASSUME_NONNULL_END
