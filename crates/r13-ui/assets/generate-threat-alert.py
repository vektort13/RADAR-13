"""Reproduce the original RADAR-13 notification: a quiet, two-tone radar ping."""

import math
from pathlib import Path
import struct
import wave


SAMPLE_RATE = 44_100
DURATION_SECONDS = 0.60
NOTES = [(0.018, 0.215, 622.254, 0.20), (0.255, 0.292, 830.609, 0.18)]


def sample(t: float) -> int:
    value = 0.0
    for start, duration, frequency, amplitude in NOTES:
        elapsed = t - start
        if 0 <= elapsed < duration:
            attack = min(1.0, elapsed / 0.014)
            release = min(1.0, (duration - elapsed) / 0.055)
            envelope = attack * release * math.exp(-3.2 * elapsed / duration)
            fundamental = math.sin(2 * math.pi * frequency * elapsed)
            harmonic = 0.12 * math.sin(2 * math.pi * frequency * 2 * elapsed)
            value += amplitude * envelope * (fundamental + harmonic)
    return round(max(-1, min(1, value)) * 32_767)


if __name__ == "__main__":
    path = Path(__file__).with_name("threat-alert.wav")
    frames = b"".join(
        struct.pack("<h", sample(index / SAMPLE_RATE))
        for index in range(int(SAMPLE_RATE * DURATION_SECONDS))
    )
    with wave.open(str(path), "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(SAMPLE_RATE)
        out.writeframes(frames)
