"""Cookie decoding for the toy app. A test fixture for Araxy; it is read, never run."""
import base64
import pickle


def decode(blob):
    raw = base64.b64decode(blob)
    return pickle.loads(raw)
