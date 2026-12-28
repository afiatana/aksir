"""Release child processes before temporary directories, also on Windows."""
import contextlib
import tempfile


@contextlib.contextmanager
def server_dir(test):
    directory = tempfile.TemporaryDirectory()
    # unittest runs cleanups in reverse order even when setup fails.
    test.addCleanup(directory.cleanup)
    yield directory.name


def stop_server(proc):
    proc.kill()
    proc.wait(timeout=10)
