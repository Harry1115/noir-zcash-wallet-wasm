//! 释放时清零的全局分配器(尽力而为的纵深防御)。
//!
//! Rust 侧释放的每一块堆内存(序列化出来的秘密字节、uniffi 的 RustBuffer、各类中间值)在归还给系统之前
//! 都会被覆写为 0,降低秘密残留在已释放内存里被读到的可能。
//!
//! 它**不能**覆盖:Swift 侧拿到的 `Data` 副本、栈和寄存器里的临时拷贝、被系统换出到磁盘的页。
//! 这些需要调用方配合(用完立即清零 `Data`、尽量缩短秘密在内存里停留的时间)。

use std::alloc::{GlobalAlloc, Layout};
use zeroize::Zeroize;

/// 包装任意分配器,在 `dealloc` / `realloc` 释放旧内存前清零。
pub struct ZeroizingAlloc<A: GlobalAlloc>(pub A);

unsafe impl<A: GlobalAlloc> GlobalAlloc for ZeroizingAlloc<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.0.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // 写入不会被编译器优化掉(zeroize 使用 volatile 写)
        core::slice::from_raw_parts_mut(ptr, layout.size()).zeroize();
        self.0.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // 不用底层 realloc:它可能原地搬移而不清除旧块。改为"新分配 + 拷贝 + 清零释放旧块"
        let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
        let new_ptr = self.0.alloc(new_layout);
        if !new_ptr.is_null() {
            core::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
            self.dealloc(ptr, layout);
        }
        new_ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::System;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// 记录"交还给底层分配器时内存是否已全为 0"的探针
    struct Probe {
        freed: AtomicUsize,
        freed_dirty: AtomicUsize,
    }

    unsafe impl GlobalAlloc for Probe {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            System.alloc(l)
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            let s = core::slice::from_raw_parts(p, l.size());
            self.freed.fetch_add(1, Ordering::SeqCst);
            if s.iter().any(|b| *b != 0) {
                self.freed_dirty.fetch_add(1, Ordering::SeqCst);
            }
            System.dealloc(p, l)
        }
    }

    #[test]
    fn dealloc_hands_zeroed_memory_to_the_inner_allocator() {
        let a = ZeroizingAlloc(Probe { freed: AtomicUsize::new(0), freed_dirty: AtomicUsize::new(0) });
        let l = Layout::from_size_align(64, 8).unwrap();
        unsafe {
            let p = a.alloc(l);
            core::ptr::write_bytes(p, 0xAA, 64);
            a.dealloc(p, l);
        }
        assert_eq!(a.0.freed.load(Ordering::SeqCst), 1);
        assert_eq!(a.0.freed_dirty.load(Ordering::SeqCst), 0, "memory must be zero when freed");
    }

    #[test]
    fn realloc_zeroes_the_old_block_and_keeps_contents() {
        let a = ZeroizingAlloc(Probe { freed: AtomicUsize::new(0), freed_dirty: AtomicUsize::new(0) });
        let l = Layout::from_size_align(32, 8).unwrap();
        unsafe {
            let p = a.alloc(l);
            core::ptr::write_bytes(p, 0x5C, 32);
            let q = a.realloc(p, l, 128);
            assert!(core::slice::from_raw_parts(q, 32).iter().all(|b| *b == 0x5C), "contents preserved");
            a.dealloc(q, Layout::from_size_align(128, 8).unwrap());
        }
        assert_eq!(a.0.freed.load(Ordering::SeqCst), 2);
        assert_eq!(a.0.freed_dirty.load(Ordering::SeqCst), 0);
    }
}
