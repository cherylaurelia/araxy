"""Profile loading for the toy app. A test fixture for Araxy; it is read, never run."""
from codec import decode


def load_profile(request):
    blob = request.cookies["profile"]
    return decode(blob)
