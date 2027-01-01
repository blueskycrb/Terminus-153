#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^krw_log_block_t)(NSString* line);

typedef NS_ENUM(NSInteger, KRWStatus) {
    KRWStatusOK = 0,
    KRWStatusNotReady = -1,
    KRWStatusInvalidArgument = -2,
    KRWStatusOutOfRange = -3,
    KRWStatusPrimitiveFailed = -4,
};

/// Runtime kernel addresses for the active session. Both values are measured
/// in bytes. `kernelBase` is the loaded Mach-O header address and
/// `kernelSlide` is the amount added to an unslid kernelcache address.
typedef struct {
    uint64_t kernelSlide;
    uint64_t kernelBase;
} KRWInfo;

/// Initializes one process-wide kernel read/write session. Terminus selects
/// the usable carrier from the running kernel and ANE. A successful return
/// guarantees that both buffer functions below are available. Calls are
/// serialized, so callers can use the API from different threads. A repeated
/// call returns success when the existing session is ready. After a setup
/// failure, the next call finishes any incomplete cleanup before it retries.
FOUNDATION_EXPORT int krw_init(krw_log_block_t _Nullable logger);

/// Restores kernel state owned by the session and releases its resources.
/// Call this before the process exits. The socket carrier uses an app-backed
/// receive-queue header until this function restores the six kernel queue
/// words. Closing that socket first can panic the kernel.
FOUNDATION_EXPORT int krw_deinit(void);

/// Copies `size` bytes from mapped kernel virtual address `kaddr` into the
/// caller-owned `output` buffer. The range can be unaligned and can cross
/// kernel pages. A zero-byte request succeeds without accessing either range.
FOUNDATION_EXPORT int krw_kreadbuf(uint64_t kaddr, void* output, size_t size);

/// Stores one aligned 64-bit word and verifies it by readback.
FOUNDATION_EXPORT int krw_kwrite64(uint64_t kaddr, uint64_t value);

/// Zeroes one aligned 64-bit word through the ANE hardware write primitive.
/// The ANE model store path is not an EL1 store, so it is a candidate for
/// read-only zone pages; whether SPTM hardware allows it is what ROOT probes.
FOUNDATION_EXPORT int krw_kzero64_ane(uint64_t kaddr);

/// Stores an arbitrary aligned 64-bit word through the ANE write primitive
/// (zero64 followed by the max write template). No readback is performed here.
FOUNDATION_EXPORT int krw_kwrite64_ane(uint64_t kaddr, uint64_t value);

/// Runs only the ANE max write template (the unsigned-max store) on one
/// aligned 64-bit word. Used to isolate the max store from the zero store.
FOUNDATION_EXPORT int krw_kmax64_ane(uint64_t kaddr, uint64_t value);

FOUNDATION_EXPORT KRWInfo krw_info(void);
FOUNDATION_EXPORT NSString* krw_last_error(void);

NS_ASSUME_NONNULL_END
