"""Costo de AES-GCM en CAN-FD (CAN-Secure) frente a un MAC truncado tipo SecOC.

Compara frames, bytes, tiempo de bus, tiempo de CPU y bits de MAC para el mismo
payload. El tiempo de bus se calcula contando los bits de cada frame real,
incluido el bit stuffing; no se mide en hardware.

El modo SecOC sigue los parametros de AUTOSAR SecOC Profile 1 (AES-128-CMAC,
8 bits de contador y 24 bits de MAC por frame), pero no es una implementacion
de AUTOSAR: no incluye sincronizacion de contadores ni gestion de claves.
"""
import argparse
import hmac
import math
import random
import statistics
import time

import can
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.cmac import CMAC

from core.crypto import AES_GCM_TAG_SIZE, DEMO_KEY
from core.frame_codec import CAN_FD_DLC_LENGTHS, MAX_PLAINTEXT_SIZE, FrameCodec
from core.frame_reassembler import FrameAssemblyError, FrameReassembler
from core.key_manager import KeyManager
from core.replay_guard import ReplayGuard
from eval.metrics import _percentile, write_report

BASE_ID = 0x200
DEFAULT_SIZES = (4, 8, 16, 32, 59)
DEFAULT_OUTPUT = "results/costo-seguridad.json"
CAN_CLASSIC_MAX = 8
CAN_FD_MAX = 64

SECOC_FV_BYTES = 1
SECOC_MAC_BYTES = 3
SECOC_OVERHEAD = SECOC_FV_BYTES + SECOC_MAC_BYTES
# Profile 1 no fija el largo del contador completo; se usan 64 bits, como en Profile 3.
SECOC_FULL_FV_BYTES = 8


def _message(can_id: int, data: bytes, fd: bool) -> can.Message:
    return can.Message(arbitration_id=can_id, data=data, is_fd=fd, bitrate_switch=fd, is_extended_id=False)


def _pad_fd(data: bytes) -> bytes:
    return data.ljust(next(size for size in CAN_FD_DLC_LENGTHS if size >= len(data)), b"\x00")


class PlainScheme:
    """Payload sin proteccion, dividido en tantos frames como haga falta."""

    mac_bits = 0
    encrypted = False

    def __init__(self, fd: bool):
        self.fd = fd
        self.chunk = CAN_FD_MAX if fd else CAN_CLASSIC_MAX

    def prepare(self, payload: bytes) -> list[can.Message]:
        chunks = [payload[i:i + self.chunk] for i in range(0, len(payload), self.chunk)]
        return [_message(BASE_ID, _pad_fd(part) if self.fd else part, self.fd) for part in chunks]

    def verify(self, frames: list[can.Message], size: int) -> bytes | None:
        return b"".join(bytes(frame.data) for frame in frames)[:size]


class SecOCScheme:
    """Cada frame lleva: datos | contador truncado (8 bits) | MAC truncado (24 bits)."""

    mac_bits = SECOC_MAC_BYTES * 8
    encrypted = False

    def __init__(self, fd: bool, key: bytes = DEMO_KEY[:16]):
        self.fd = fd
        self.chunk = (CAN_FD_MAX if fd else CAN_CLASSIC_MAX) - SECOC_OVERHEAD
        self.key = key
        self.tx_counter = 0
        self.rx_counter = 0

    def _mac(self, data: bytes, counter: int) -> bytes:
        cmac = CMAC(algorithms.AES(self.key))
        cmac.update(BASE_ID.to_bytes(2, "big") + data + counter.to_bytes(SECOC_FULL_FV_BYTES, "big"))
        return cmac.finalize()[:SECOC_MAC_BYTES]

    def prepare(self, payload: bytes) -> list[can.Message]:
        frames = []
        for i in range(0, len(payload), self.chunk):
            data = payload[i:i + self.chunk]
            if self.fd:
                # El relleno va antes del contador y del MAC, y queda autenticado.
                data = _pad_fd(data + bytes(SECOC_OVERHEAD))[:-SECOC_OVERHEAD]
            self.tx_counter += 1
            trailer = bytes((self.tx_counter & 0xFF,)) + self._mac(data, self.tx_counter)
            frames.append(_message(BASE_ID, data + trailer, self.fd))
        return frames

    def verify(self, frames: list[can.Message], size: int) -> bytes | None:
        received = b""
        for frame in frames:
            raw = bytes(frame.data)
            data, truncated, mac = raw[:-SECOC_OVERHEAD], raw[-SECOC_OVERHEAD], raw[-SECOC_MAC_BYTES:]
            # Reconstruye el contador completo: el siguiente valor que termina en esos 8 bits.
            counter = (self.rx_counter & ~0xFF) | truncated
            if counter <= self.rx_counter:
                counter += 0x100
            if not hmac.compare_digest(mac, self._mac(data, counter)):
                return None
            self.rx_counter = counter
            received += data
        return received[:size]


class CANSecureScheme:
    """Usa los modulos reales de core/, en el mismo orden que nodes/secure_ecu.py."""

    mac_bits = AES_GCM_TAG_SIZE * 8
    encrypted = True
    fd = True

    def __init__(self):
        self.sender = KeyManager(DEMO_KEY)
        self.receiver = KeyManager(DEMO_KEY)
        self.reassembler = FrameReassembler()
        self.replay_guard = ReplayGuard()

    def prepare(self, payload: bytes) -> list[can.Message]:
        counter = self.sender.next_sequence(BASE_ID)
        nonce, ciphertext, tag = self.sender.encrypt(
            BASE_ID, payload, FrameCodec.associated_data(BASE_ID, counter)
        )
        return [
            _message(BASE_ID, FrameCodec.pack_data_frame(ciphertext, counter), True),
            _message(BASE_ID + 1, FrameCodec.pack_auth_frame(nonce, tag, counter, len(ciphertext)), True),
        ]

    def verify(self, frames: list[can.Message], size: int) -> bytes | None:
        assembled = None
        for frame in frames:
            try:
                assembled = self.reassembler.feed(frame.arbitration_id, frame.data, is_fd=True)
            except FrameAssemblyError:
                return None
        if assembled is None or not self.replay_guard.is_valid_sequence(BASE_ID, assembled.seq_counter):
            return None
        try:
            plaintext = self.receiver.decrypt(
                BASE_ID, assembled.ciphertext, assembled.nonce, assembled.tag,
                FrameCodec.associated_data(BASE_ID, assembled.seq_counter),
            )
        except InvalidTag:
            return None
        return plaintext if self.replay_guard.accept_sequence(BASE_ID, assembled.seq_counter) else None


SCHEMES = {
    "can_sin_proteccion": ("CAN clásico sin protección", lambda: PlainScheme(fd=False)),
    "can_secoc": ("CAN clásico + MAC truncado", lambda: SecOCScheme(fd=False)),
    "canfd_sin_proteccion": ("CAN-FD sin protección", lambda: PlainScheme(fd=True)),
    "canfd_secoc": ("CAN-FD + MAC truncado", lambda: SecOCScheme(fd=True)),
    "canfd_can_secure": ("CAN-FD + AES-GCM (CAN-Secure)", CANSecureScheme),
}


def _bits(value: int, width: int) -> list[int]:
    return [(value >> shift) & 1 for shift in range(width - 1, -1, -1)]


def _stuff_positions(bits: list[int]) -> list[int]:
    """Posiciones tras las que CAN inserta un bit opuesto (cinco bits iguales seguidos)."""
    positions, previous, run = [], None, 0
    for index, bit in enumerate(bits):
        run = run + 1 if bit == previous else 1
        previous = bit
        if run == 5:
            positions.append(index)
            previous, run = 1 - bit, 1
    return positions


def _crc15(bits: list[int]) -> int:
    crc = 0
    for bit in bits:
        invert = bit ^ (crc >> 14)
        crc = (crc << 1) & 0x7FFF
        if invert:
            crc ^= 0x4599
    return crc


def frame_bits(message: can.Message) -> tuple[int, int]:
    """Devuelve (bits a velocidad nominal, bits a velocidad de datos), con stuffing e IFS."""
    data = [bit for byte in message.data for bit in _bits(byte, 8)]
    identifier = _bits(message.arbitration_id, 11)
    if not message.is_fd:
        # SOF, ID, RTR, IDE, r0, DLC, datos y CRC; el stuffing cubre toda esta zona.
        body = [0] + identifier + [0, 0, 0] + _bits(len(message.data), 4) + data
        body += _bits(_crc15(body), 15)
        # Delimitador CRC, ACK, delimitador ACK, EOF (7) e IFS (3).
        return len(body) + len(_stuff_positions(body)) + 13, 0

    # SOF, ID, RRS, IDE, FDF, res y BRS van a velocidad nominal.
    arbitration = [0] + identifier + [0, 0, 1, 0, 1]
    dlc = CAN_FD_DLC_LENGTHS.index(len(message.data))
    fast = [0] + _bits(dlc, 4) + data
    stuffed = _stuff_positions(arbitration + fast)
    stuffed_arbitration = sum(position < len(arbitration) for position in stuffed)
    # Contador de stuffing (4) + CRC, con un bit fijo al inicio y otro cada 4 bits.
    crc_field = 4 + (17 if len(message.data) <= 16 else 21)
    crc_field += 1 + crc_field // 4
    nominal = len(arbitration) + stuffed_arbitration + 12
    return nominal, len(fast) + len(stuffed) - stuffed_arbitration + crc_field + 1


def bus_time_us(frames: list[can.Message], nominal_bitrate: int, data_bitrate: int) -> float:
    total = 0.0
    for frame in frames:
        nominal, fast = frame_bits(frame)
        total += nominal / nominal_bitrate + fast / data_bitrate
    return total * 1_000_000


def check_scheme(factory) -> dict:
    """Comprueba que el esquema acepta lo legitimo y rechaza lo alterado y lo repetido."""
    payload = bytes(range(16))
    scheme = factory()
    legitimate = scheme.prepare(payload)
    accepted = scheme.verify(legitimate, len(payload)) == payload
    replay_rejected = scheme.verify(legitimate, len(payload)) is None
    altered = scheme.prepare(payload)
    # Byte 5: dentro de los datos en CAN-FD y dentro del MAC en CAN clasico.
    altered[0].data[5] ^= 0x01
    return {
        "legitimate_accepted": accepted,
        "replay_rejected": replay_rejected,
        "altered_rejected": scheme.verify(altered, len(payload)) is None,
    }


def _measure_size(size: int, messages: int, nominal_bitrate: int, data_bitrate: int, rng) -> dict:
    schemes = {name: factory() for name, (_, factory) in SCHEMES.items()}
    samples = {name: {"prepare": [], "verify": [], "bus": []} for name in schemes}
    shape = {}
    warmup = max(10, messages // 20)
    for index in range(messages + warmup):
        payload = rng.randbytes(size)
        # Se alternan los esquemas para que la carga de la PC afecte a todos por igual.
        for name, scheme in schemes.items():
            started = time.perf_counter_ns()
            frames = scheme.prepare(payload)
            prepared = time.perf_counter_ns()
            received = scheme.verify(frames, size)
            verified = time.perf_counter_ns()
            if received != payload:
                raise RuntimeError(f"{name} no recupero el payload original de {size} bytes.")
            if index < warmup:
                continue
            samples[name]["prepare"].append((prepared - started) / 1000)
            samples[name]["verify"].append((verified - prepared) / 1000)
            samples[name]["bus"].append(bus_time_us(frames, nominal_bitrate, data_bitrate))
            shape[name] = (len(frames), sum(len(frame.data) for frame in frames))

    return {
        name: {
            "frames": shape[name][0],
            "frame_payload_bytes": shape[name][1],
            "bus_time_us_mean": round(statistics.mean(values["bus"]), 1),
            "prepare_us_median": round(statistics.median(values["prepare"]), 1),
            "prepare_us_p95": _percentile(values["prepare"], 0.95),
            "verify_us_median": round(statistics.median(values["verify"]), 1),
            "verify_us_p95": _percentile(values["verify"], 0.95),
        }
        for name, values in samples.items()
    }


def _measure_primitives(size: int, messages: int) -> dict:
    """Tiempo de cada operacion criptografica aislada, sin formato de frames."""
    payload, aad, nonce = bytes(size), bytes(8), bytes(12)
    aes_gcm = AESGCM(DEMO_KEY)
    secoc = SecOCScheme(fd=True)
    key_manager = KeyManager(DEMO_KEY)
    operations = {
        # Nonce fijo solo para cronometrar: el resultado se descarta y nunca se transmite.
        "aes_256_gcm_us_median": lambda: aes_gcm.encrypt(nonce, payload, aad),
        "aes_128_cmac_us_median": lambda: secoc._mac(payload, 1),
        "hkdf_key_derivation_us_median": lambda: key_manager._derive_message_key(BASE_ID),
    }
    result = {}
    for name, operation in operations.items():
        times = []
        for _ in range(messages):
            started = time.perf_counter_ns()
            operation()
            times.append((time.perf_counter_ns() - started) / 1000)
        result[name] = round(statistics.median(times), 2)
    return result


def _forgery(name: str, nominal_bitrate: int, data_bitrate: int) -> dict:
    """Esfuerzo para acertar un MAC al azar ocupando el bus al 100 %."""
    scheme = SCHEMES[name][1]()
    # Un intento es la unidad autenticada mas corta: un frame SecOC o un par CAN-Secure.
    attempt_us = bus_time_us(scheme.prepare(bytes(range(1, 5))), nominal_bitrate, data_bitrate)
    attempts = math.log(2) * 2 ** scheme.mac_bits
    return {
        "mac_bits": scheme.mac_bits,
        "attempt_bus_time_us": round(attempt_us, 1),
        "attempts_for_50_percent": attempts,
        "hours_for_50_percent_at_full_bus": attempts * attempt_us / 3_600_000_000,
    }


def run_cost_comparison(
    messages: int = 2000,
    sizes=DEFAULT_SIZES,
    nominal_bitrate: int = 500_000,
    data_bitrate: int = 2_000_000,
    seed: int = 11,
) -> dict:
    if messages < 1:
        raise ValueError("El numero de mensajes debe ser positivo.")
    if nominal_bitrate < 1 or data_bitrate < 1:
        raise ValueError("Las velocidades del bus deben ser positivas.")
    if any(not 1 <= size <= MAX_PLAINTEXT_SIZE for size in sizes):
        raise ValueError(f"Cada payload debe tener entre 1 y {MAX_PLAINTEXT_SIZE} bytes.")

    rng = random.Random(seed)
    checks = {name: check_scheme(factory) for name, (_, factory) in SCHEMES.items()}
    return {
        "schema_version": 1,
        "environment": "Tiempo de bus calculado y tiempo de CPU medido en PC; no es hardware CAN.",
        "configuration": {
            "messages_per_size": messages,
            "nominal_bitrate": nominal_bitrate,
            "data_bitrate": data_bitrate,
            "seed": seed,
            "secoc_profile": "AUTOSAR SecOC Profile 1 (24Bit-CMAC-8Bit-FV)",
        },
        "checks": checks,
        "security": {
            name: _forgery(name, nominal_bitrate, data_bitrate)
            for name in ("can_secoc", "canfd_secoc", "canfd_can_secure")
        },
        "primitives_16_bytes": _measure_primitives(16, messages),
        "sizes": {
            str(size): _measure_size(size, messages, nominal_bitrate, data_bitrate, rng)
            for size in sizes
        },
    }


def _checks_ok(report: dict) -> bool:
    """Los esquemas protegidos rechazan ataques; los demas solo deben entregar el mensaje."""
    return all(
        all(check.values()) if name in report["security"] else check["legitimate_accepted"]
        for name, check in report["checks"].items()
    )


def print_cost_summary(report: dict) -> None:
    config = report["configuration"]
    print("=================== COSTO DE LA SEGURIDAD ===================")
    print(
        f"{config['messages_per_size']} mensajes por tamaño | bus {config['nominal_bitrate'] // 1000} kbit/s, "
        f"datos CAN-FD {config['data_bitrate'] // 1000} kbit/s"
    )
    print("\nComprobación funcional (alterado y repetido):")
    for name, check in report["checks"].items():
        altered = "rechaza" if check["altered_rejected"] else "NO detecta"
        replay = "rechaza" if check["replay_rejected"] else "NO detecta"
        print(f"  {SCHEMES[name][0]:<32} alterado: {altered:<11} repetido: {replay}")

    for size, results in report["sizes"].items():
        print(f"\nPayload de {size} bytes")
        print(f"  {'Esquema':<32}{'Frames':>7}{'Bytes':>7}{'Bus µs':>9}{'Prep. µs':>10}{'Verif. µs':>11}")
        for name, row in results.items():
            print(
                f"  {SCHEMES[name][0]:<32}{row['frames']:>7}{row['frame_payload_bytes']:>7}"
                f"{row['bus_time_us_mean']:>9}{row['prepare_us_median']:>10}{row['verify_us_median']:>11}"
            )

    print("\nFalsificación por azar (50 % de éxito, bus al 100 %):")
    for name, row in report["security"].items():
        hours = row["hours_for_50_percent_at_full_bus"]
        effort = f"{hours:.2f} horas" if hours < 1000 else f"{hours / 8766:.1e} años"
        print(f"  {SCHEMES[name][0]:<32}{row['mac_bits']:>4} bits de MAC | {effort}")

    primitives = report["primitives_16_bytes"]
    print("\nOperación criptográfica aislada, 16 bytes (mediana, µs):")
    print(f"  AES-256-GCM: {primitives['aes_256_gcm_us_median']}")
    print(f"  AES-128-CMAC: {primitives['aes_128_cmac_us_median']}")
    print(f"  Derivación HKDF de la clave por ID: {primitives['hkdf_key_derivation_us_median']}")
    print("=============================================================")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compara el costo de AES-GCM en CAN-FD con un MAC truncado tipo SecOC."
    )
    parser.add_argument("--messages", type=int, default=2000, help="mensajes por tamaño de payload (default: 2000)")
    parser.add_argument("--sizes", type=int, nargs="+", default=list(DEFAULT_SIZES), help="payloads en bytes, de 1 a 59")
    parser.add_argument("--bitrate", type=int, default=500_000, help="velocidad nominal en bit/s (default: 500000)")
    parser.add_argument("--data-bitrate", type=int, default=2_000_000, help="velocidad de datos CAN-FD en bit/s (default: 2000000)")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help=f"reporte JSON (default: {DEFAULT_OUTPUT})")
    args = parser.parse_args()

    try:
        report = run_cost_comparison(args.messages, args.sizes, args.bitrate, args.data_bitrate)
    except ValueError as error:
        parser.error(str(error))
    print_cost_summary(report)
    write_report(report, args.output)
    print(f"\nReporte JSON guardado en: {args.output}")
    if not _checks_ok(report):
        print("[FAIL] Un esquema no paso la comprobación funcional.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
