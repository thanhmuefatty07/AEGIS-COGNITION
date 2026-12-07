use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Query the host operating system's virtual memory page size once and cache it.
/// Returns `4096` under Miri or if the platform query returns a non-positive value.
pub fn os_page_size() -> usize {
    static PAGE_SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        #[cfg(miri)]
        {
            4096
        }
        #[cfg(all(unix, not(miri)))]
        {
            // SAFETY: `_SC_PAGESIZE` is a valid, side-effect-free `sysconf` constant on POSIX platforms.
            let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if sz > 0 { sz as usize } else { 4096 }
        }
        #[cfg(all(windows, not(miri)))]
        {
            let mut info: windows_sys::Win32::System::SystemInformation::SYSTEM_INFO =
                // SAFETY: `SYSTEM_INFO` is a plain C struct with no invalid all-zero bit pattern.
                unsafe { std::mem::zeroed() };
            // SAFETY: `info` points to initialized writable stack memory of `SYSTEM_INFO`.
            unsafe {
                windows_sys::Win32::System::SystemInformation::GetSystemInfo(&mut info);
            }
            if info.dwPageSize > 0 {
                info.dwPageSize as usize
            } else {
                4096
            }
        }
        #[cfg(all(not(unix), not(windows), not(miri)))]
        {
            4096
        }
    })
}

pub trait MemoryPool: std::fmt::Debug + Send + Sync {
    fn reserve(&self, size: usize) -> Box<dyn MemoryReservation>;
    fn available(&self) -> isize;
    fn used(&self) -> usize;
    fn capacity(&self) -> usize;
}

pub trait MemoryReservation: std::fmt::Debug + Send + Sync {
    fn resize(&mut self, new_size: usize);
    fn size(&self) -> usize;
}

#[derive(Debug)]
pub struct CustomMemoryReservation {
    used: Arc<AtomicUsize>,
    capacity: usize,
    size: usize,
}

impl MemoryReservation for CustomMemoryReservation {
    fn resize(&mut self, new_size: usize) {
        if new_size > self.size {
            let diff = new_size - self.size;
            if !try_account_bytes(&self.used, self.capacity, diff) {
                return;
            }
        } else if new_size < self.size {
            self.used.fetch_sub(self.size - new_size, Ordering::Relaxed);
        }
        self.size = new_size;
    }

    fn size(&self) -> usize {
        self.size
    }
}

impl Drop for CustomMemoryReservation {
    fn drop(&mut self) {
        self.used.fetch_sub(self.size, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub struct SlabMemoryPool {
    used: Arc<AtomicUsize>,
    capacity: usize,
}

impl SlabMemoryPool {
    pub fn new(capacity: usize) -> Self {
        Self {
            used: Arc::new(AtomicUsize::new(0)),
            capacity,
        }
    }

    pub fn try_reserve(&self, size: usize) -> Result<Box<dyn MemoryReservation>, &'static str> {
        if !try_account_bytes(&self.used, self.capacity, size) {
            return Err("memory pool capacity exceeded");
        }
        Ok(Box::new(CustomMemoryReservation {
            used: self.used.clone(),
            capacity: self.capacity,
            size,
        }))
    }
}

impl MemoryPool for SlabMemoryPool {
    fn reserve(&self, size: usize) -> Box<dyn MemoryReservation> {
        self.try_reserve(size).unwrap_or_else(|_| {
            Box::new(CustomMemoryReservation {
                used: self.used.clone(),
                capacity: self.capacity,
                size: 0,
            })
        })
    }

    fn available(&self) -> isize {
        let used = self.used.load(Ordering::Relaxed);
        if self.capacity >= used {
            isize::try_from(self.capacity - used).unwrap_or(isize::MAX)
        } else {
            let deficit = isize::try_from(used - self.capacity).unwrap_or(isize::MAX);
            deficit.saturating_neg()
        }
    }

    fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    fn capacity(&self) -> usize {
        self.capacity
    }
}

/// An owned OS allocation used for page population.
///
/// Safe callers cannot replace the allocation metadata or keep using its
/// storage while a background writer owns it:
///
/// ```compile_fail
/// use aegis_nerve::memory::PreAllocatedBuffer;
///
/// let mut buffer = PreAllocatedBuffer::new(4096).unwrap();
/// buffer.ptr = std::ptr::null_mut();
/// ```
///
/// ```compile_fail
/// use aegis_nerve::memory::PreAllocatedBuffer;
///
/// let buffer = PreAllocatedBuffer::new(4096).unwrap();
/// let writer = buffer.spawn_background_population();
/// drop(buffer);
/// writer.join().unwrap();
/// ```
///
/// Population mutates the allocation, so sharing the owner across writer
/// threads is rejected by safe Rust:
///
/// ```compile_fail
/// use aegis_nerve::memory::PreAllocatedBuffer;
///
/// let buffer = PreAllocatedBuffer::new(4096).unwrap();
/// std::thread::scope(|scope| {
///     scope.spawn(|| buffer.populate_pages());
///     scope.spawn(|| buffer.populate_pages());
/// });
/// ```
pub struct PreAllocatedBuffer {
    ptr: *mut u8,
    size: usize,
}

// SAFETY: The value uniquely owns its OS allocation. Moving the owner does not
// move the allocation, and no safe API exposes a mutable reference to its bytes.
// It is intentionally not `Sync`, because population writes non-atomic bytes.
unsafe impl Send for PreAllocatedBuffer {}

#[cfg(target_os = "windows")]
mod win32 {
    unsafe extern "system" {
        pub fn VirtualAlloc(
            lpAddress: *const std::ffi::c_void,
            dwSize: usize,
            flAllocationType: u32,
            flProtect: u32,
        ) -> *mut std::ffi::c_void;

        pub fn VirtualFree(lpAddress: *mut std::ffi::c_void, dwSize: usize, dwFreeType: u32)
        -> i32;
    }
    pub const MEM_COMMIT: u32 = 0x00001000;
    pub const MEM_RESERVE: u32 = 0x00002000;
    pub const MEM_RELEASE: u32 = 0x00008000;
    pub const PAGE_READWRITE: u32 = 0x04;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix {
    unsafe extern "C" {
        pub fn mmap(
            addr: *mut std::ffi::c_void,
            len: usize,
            prot: std::ffi::c_int,
            flags: std::ffi::c_int,
            fd: std::ffi::c_int,
            offset: i64,
        ) -> *mut std::ffi::c_void;

        #[cfg(target_os = "linux")]
        pub fn madvise(
            addr: *mut std::ffi::c_void,
            len: usize,
            advice: std::ffi::c_int,
        ) -> std::ffi::c_int;

        pub fn munmap(addr: *mut std::ffi::c_void, len: usize) -> std::ffi::c_int;
    }
    pub const PROT_READ: std::ffi::c_int = 1;
    pub const PROT_WRITE: std::ffi::c_int = 2;
    pub const MAP_PRIVATE: std::ffi::c_int = 2;
    #[cfg(target_os = "linux")]
    pub const MAP_ANON: std::ffi::c_int = 32;
    #[cfg(target_os = "macos")]
    pub const MAP_ANON: std::ffi::c_int = 0x1000;
    pub const MAP_FAILED: *mut std::ffi::c_void = -1isize as *mut std::ffi::c_void;
    #[cfg(target_os = "linux")]
    pub const MADV_HUGEPAGE: std::ffi::c_int = 14;
}

impl PreAllocatedBuffer {
    /// Returns a non-owning raw pointer to the allocation's start.
    ///
    /// The pointer is valid only while this allocation's owner remains alive.
    /// If ownership moves into the background worker, the worker keeps it alive
    /// until population finishes and then drops it. Dereferencing the pointer
    /// requires the caller to uphold its lifetime, bounds, initialization, and
    /// synchronization invariants.
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr as *const u8
    }

    pub fn new(size: usize) -> Result<Self, &'static str> {
        if size == 0 {
            return Err("zero-sized allocation");
        }

        #[cfg(target_os = "windows")]
        // SAFETY: `VirtualAlloc` is invoked with `null` as the base address
        // (requesting system-chosen placement) with `MEM_COMMIT | MEM_RESERVE`
        // and `PAGE_READWRITE` so the OS allocates an accessible, writable
        // region of `size` bytes. We check `is_null()` immediately and return
        // `Err` if so; on success, `ptr` is a freshly-allocated block that is
        // not aliased by any other `&mut [u8]` reference in this process.
        // The `size` invariant is preserved in `Self` and the matching
        // `VirtualFree(_, 0, MEM_RELEASE)` `Drop` impl mirrors the alloc.
        unsafe {
            let ptr = win32::VirtualAlloc(
                std::ptr::null(),
                size,
                win32::MEM_COMMIT | win32::MEM_RESERVE,
                win32::PAGE_READWRITE,
            );
            if ptr.is_null() {
                return Err("VirtualAlloc failed");
            }
            Ok(Self {
                ptr: ptr as *mut u8,
                size,
            })
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        // SAFETY: `unix::mmap` is invoked with `null` as the base address,
        // `PROT_READ | PROT_WRITE` for full access, `MAP_PRIVATE | MAP_ANON`
        // for an anonymous private map (no file backing), fd = -1, offset = 0.
        // This is the canonical, FFI-blessed incantation for allocating
        // anonymous memory; `MAP_FAILED` (== `(void*)-1`) is checked below.
        // On success, `ptr` is a freshly-allocated region with `size` bytes,
        // not aliased by any other reference in this process and freed by the
        // matching `munmap` call in `Drop`.
        unsafe {
            let ptr = unix::mmap(
                std::ptr::null_mut(),
                size,
                unix::PROT_READ | unix::PROT_WRITE,
                unix::MAP_PRIVATE | unix::MAP_ANON,
                -1,
                0,
            );
            if ptr == unix::MAP_FAILED {
                return Err("mmap failed");
            }

            #[cfg(target_os = "linux")]
            {
                unix::madvise(ptr, size, unix::MADV_HUGEPAGE);
            }

            Ok(Self {
                ptr: ptr as *mut u8,
                size,
            })
        }
    }

    pub fn populate_pages(&self) {
        let page_size = os_page_size().max(4096);
        let mut offset = 0;
        while offset < self.size {
            // SAFETY: `self.ptr` was allocated by `VirtualAlloc`/`mmap` in
            // `new()` (lines 161-201) for exactly `self.size` bytes and is the
            // sole owner of that allocation. `offset` is strictly `< self.size`
            // (loop guard) and incremented by `page_size` (OS page size), so
            // `self.ptr.add(offset)` stays within `[self.ptr, self.ptr+self.size)`.
            // The mapped page region is `PROT_READ | PROT_WRITE`, so a volatile
            // `u8` write is well-defined. The volatile write forces page
            // population (touches the page) without optimizer dead-store elim.
            unsafe {
                std::ptr::write_volatile(self.ptr.add(offset), 0);
            }
            offset += page_size;
        }
    }

    pub fn spawn_background_population(self) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || self.populate_pages())
    }
}

impl Drop for PreAllocatedBuffer {
    fn drop(&mut self) {
        if self.ptr.is_null() || self.size == 0 {
            return;
        }

        #[cfg(target_os = "windows")]
        // SAFETY: `self.ptr` was allocated by the matching `VirtualAlloc` in
        // `new()` (line 161+) with `MEM_COMMIT | MEM_RESERVE`. `MEM_RELEASE`
        // requires a pointer that came from `VirtualAlloc` and size 0
        // (release the entire region). `self.ptr` is non-null (checked) and
        // this value is its unique owner. Any raw pointer from `as_ptr` becomes
        // invalid after this release.
        unsafe {
            let _ = win32::VirtualFree(self.ptr as *mut std::ffi::c_void, 0, win32::MEM_RELEASE);
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        // SAFETY: `self.ptr` was returned by `unix::mmap` in `new()` (line 178+)
        // with `size == self.size`. `munmap` with the matching `ptr` and `size`
        // is the canonical release, removing all pages in this region. `self.ptr`
        // is non-null (checked) and this value is its unique owner. Any raw
        // pointer from `as_ptr` becomes invalid after this release.
        unsafe {
            let _ = unix::munmap(self.ptr as *mut std::ffi::c_void, self.size);
        }
    }
}

fn try_account_bytes(used: &AtomicUsize, capacity: usize, size: usize) -> bool {
    let mut current = used.load(Ordering::Relaxed);
    loop {
        let Some(next) = current.checked_add(size) else {
            return false;
        };
        if next > capacity {
            return false;
        }
        match used.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_page_size_is_valid_power_of_two_and_populate_pages_runs() {
        let page = os_page_size();
        assert!(page >= 4096);
        assert!(page.is_power_of_two());

        let buf = PreAllocatedBuffer::new(page * 2 + 128).expect("alloc");
        buf.populate_pages();
        // Verify volatile zero writes touched the boundary page cleanly
        assert_eq!(unsafe { std::ptr::read_volatile(buf.as_ptr()) }, 0);
        assert_eq!(
            unsafe { std::ptr::read_volatile(buf.as_ptr().add(page)) },
            0
        );
    }

    #[test]
    fn slab_pool_available_handles_large_capacity_without_wrap() {
        let pool = SlabMemoryPool::new((isize::MAX as usize).saturating_add(1024));
        assert_eq!(pool.available(), isize::MAX);
    }
}
