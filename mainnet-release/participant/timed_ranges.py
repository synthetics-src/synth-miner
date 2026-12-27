"""A single, non-rerollable sequence of eligible nonce positions per person and job."""
from dataclasses import dataclass

SECOND = 1_000_000_000
POSITIONS = 100_000


def valid_job_counters(assignment, generation):
    """Wire identifiers are integers drawn from the pool's signed 64-bit counters."""
    return all(type(value) is int and minimum <= value < 2**63 for value, minimum in (
        (assignment.get("segment"), 0), (assignment.get("schedule"), 1), (generation, 0)))


@dataclass(frozen=True)
class Assignment:
    request: str
    job_id: str
    prefix: bytes
    epoch_key: bytes
    start: int
    count: int
    receiver: str
    route: str
    segment: int
    schedule: int
    boot: str
    start_ns: int
    vested_units: int
    rate: int | None

    def client_wait_ns(self, offset, *, elapsed_ns, drift_ppm=100, observed_count=None):
        """Conservative local delay from delivery; relative clocks need no shared origin."""
        if not 0 <= offset < self.count or elapsed_ns < 0 or not 0 <= drift_ppm < 1_000_000:
            raise ValueError("invalid pacing parameters")
        if self.rate is None:
            return 0
        baseline = self.vested_units if observed_count is None else observed_count * SECOND
        if type(baseline) is not int or not 0 <= baseline <= POSITIONS * SECOND:
            raise ValueError("invalid acknowledged schedule progress")
        units = max(0, (offset + 1) * SECOND - baseline)
        due = (units + self.rate - 1) // self.rate
        safe = (due * (1_000_000 + drift_ppm) + 999_999) // 1_000_000
        return max(0, safe - elapsed_ns)


def proof_id(generation, schedule, job, nonce, witness):
    """Commit the immutable fields of one original frame, including its ingress incarnation."""
    import hashlib
    import json
    fields = [generation, schedule, job, str(nonce), witness.hex()]
    return hashlib.sha256(b'K2/P4/proof/1\0' + json.dumps(fields, separators=(',', ':')).encode()).hexdigest()


def receipt_mac(token, digest, generation, receipt):
    import hmac
    data = f'K2/P4/received/1:{digest}:{generation}:{receipt}'.encode('ascii')
    return hmac.digest(token, data, 'sha256').hex()
