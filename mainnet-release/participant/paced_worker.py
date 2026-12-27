"""Local nonce pacing. All device strides use offsets in the same person-wide range."""
from dataclasses import dataclass


@dataclass
class PacedSearch:
    assignment: object
    delivered_ns: int
    device: int = 0
    devices: int = 1
    drift_ppm: int = 100
    next_offset: int | None = None

    def __post_init__(self):
        if not 0 <= self.device < self.devices:
            raise ValueError("invalid device stride")
        if self.next_offset is None:
            self.next_offset = self.device
        if self.next_offset < 0 or self.next_offset % self.devices != self.device:
            raise ValueError("cursor does not belong to this device")
        self._anchor = (self.delivered_ns, None)

    def acknowledge_progress(self, schedule, count, received_local_ns):
        """A heartbeat's count and the time it reached this device are one pacing anchor."""
        last_ns, old_count = self._anchor
        if (schedule != self.assignment.schedule or type(count) is not int
                or not 0 <= count <= self.assignment.count or received_local_ns < last_ns
                or (old_count is not None and count < old_count)):
            raise ValueError("invalid heartbeat pacing anchor")
        self._anchor = (received_local_ns, count)

    def step(self, now_ns, search, max_batch=1024):
        """Run only already-due positions; return (wait_ns, proof), or (None,None) at exhaustion.

        search takes (assignment, start_nonce, count) and returns a winning proof or None.
        A worker transport retains the proof and its original ingress generation for retry.
        """
        anchor_ns, progress = self._anchor
        if type(max_batch) is not int or max_batch < 1 or now_ns < anchor_ns:
            raise ValueError("invalid search clock or batch")
        a = self.assignment
        k = self.next_offset
        if k >= a.count:
            return None, None
        def wait(offset):
            return a.client_wait_ns(offset, elapsed_ns=now_ns - anchor_ns,
                                    drift_ppm=self.drift_ppm, observed_count=progress)
        delay = wait(k)
        if delay:
            return delay, None
        # The native core searches contiguous positions. Devices with a stride take
        # separate positions; a single device may amortize startup over due positions.
        count = 1
        if self.devices == 1:
            upper = min(max_batch, a.count-k)
            while count < upper:
                mid = (count + upper + 1) // 2
                if wait(k + mid - 1):
                    upper = mid - 1
                else:
                    count = mid
        proof = search(a, a.start + k, count)
        if proof is None:
            self.next_offset += count * self.devices
        return 0, proof
