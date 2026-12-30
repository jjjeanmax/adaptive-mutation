    # Included into the frozen Incremental class by build340.py.
    # Rows are plain numeric structs. Table is a shared read-only extension
    # object, never a duplicated owning pointer. Keep proof identity when
    # copying both the ingress ticket map and the core proof map.
    def fork_state(self):
        cdef Incremental other
        cdef int j
        if self.broken:
            raise ValueError("broken observation")
        other = Incremental.__new__(Incremental)
        other.table = self.table
        other.root = self.root
        other.rules = self.rules.copy()
        other.live = self.live.copy()
        other.aliases = self.aliases.copy()
        other.proofs = self.proofs.copy()
        other.seen = self.seen.copy()
        other.retired = self.retired.copy()
        other.groups = [self.groups[0].copy(), self.groups[1].copy()]
        other.slots = [self.slots[0].copy(), self.slots[1].copy()]
        other.reg_keys = self.reg_keys.copy()
        for j in range(2):
            other.lines[j] = self.lines[j]
            other.shadow[j] = self.shadow[j]
            other.verbs[j] = self.verbs[j]
        other.complete = self.complete
        other.changed = self.changed
        other.pending = self.pending
        other.tick = self.tick
        other.broken = False
        return other
