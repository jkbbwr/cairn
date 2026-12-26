use cairn_abi::{ConsumerControl, Cqe, ProducerControl, RingConsumer, RingProducer, Sqe};
use core::ptr::NonNull;
use std::boxed::Box;
use std::vec;

mod fs_spawn;
mod launch;
mod store;

pub(super) const RING_LEN: u32 = 16;
pub(super) const SLAB_SLOT: u16 = 5;
pub(super) const SLAB_GEN: u16 = 19;
pub(super) const SLAB_SLOT_SIZE: u32 = 512;
pub(super) const SLAB_SLOT_COUNT: u32 = 16;

pub(super) struct RingBacking {
    prod: *mut ProducerControl,
    cons: *mut ConsumerControl,
    sq: Box<[Sqe]>,
    cq: Box<[Cqe]>,
}

impl RingBacking {
    pub(super) fn new() -> Self {
        Self {
            prod: Box::into_raw(Box::new(ProducerControl::new())),
            cons: Box::into_raw(Box::new(ConsumerControl::new())),
            sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
            cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
        }
    }

    pub(super) fn split(&mut self) -> (RingProducer, RingConsumer) {
        let prod_nn = NonNull::new(self.prod).unwrap();
        let cons_nn = NonNull::new(self.cons).unwrap();
        let sq_nn = NonNull::new(self.sq.as_mut_ptr()).unwrap();
        let cq_nn = NonNull::new(self.cq.as_mut_ptr()).unwrap();
        unsafe {
            (
                RingProducer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                RingConsumer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
            )
        }
    }
}

impl Drop for RingBacking {
    fn drop(&mut self) {
        unsafe {
            drop(Box::from_raw(self.prod));
            drop(Box::from_raw(self.cons));
        }
    }
}

