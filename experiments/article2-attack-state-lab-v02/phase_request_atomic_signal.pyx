# cython: language_level=3
"""One shared 32-bit state for the trusted, single-producer numerical test.

The original ReportSlot still owns the six data words. There is only one
flight. No operation waits for a phase estimate on the path doing work.
"""
from libc.stdint cimport uintptr_t
cdef extern from *:
    """
    #include <windows.h>
    #if !defined(_WIN64)
    #error Unsupported shared state platform
    #endif
    static LONG exchange_word(int *cell, LONG expect, LONG update) {
        return InterlockedCompareExchange((volatile LONG *)cell,update,expect);
    }
    """
    long exchange_word(int *cell, long expect, long update) noexcept


cdef class Signal:
    cdef int[::1] state
    cdef int take, give

    def __init__(self, state, ready):
        if type(ready) is not bool:
            raise TypeError('direction required')
        self.state = state
        if self.state.shape[0] != 1 or (<uintptr_t>&self.state[0]) % 4:
            raise ValueError('one aligned integer required')
        self.take = 2 if ready else 0
        self.give = 1 if ready else 3

    def acquire(self, blocking):
        if blocking is not False:
            raise ValueError('nonblocking checks only')
        cdef long seen = exchange_word(&self.state[0],self.take,self.take + 1)
        if seen < 0 or seen > 3:
            raise ValueError('invalid slot state')
        return seen == self.take

    def release(self):
        if exchange_word(&self.state[0],self.give,(self.give+1)%4) != self.give:
            raise RuntimeError('invalid ownership transfer')
