"""Exercise the real Django/Waitress archive response lifecycle with no external services."""
import io
import threading
import zipfile
from types import SimpleNamespace
from unittest.mock import Mock, patch

from django.core.handlers.wsgi import WSGIHandler
from django.test import RequestFactory, SimpleTestCase
from waitress.buffers import ReadOnlyFileBasedBuffer

from presentation.backups import views


class ArchiveResponseTests(SimpleTestCase):
    def test_wsgi_file_wrapper_releases_slot_on_close(self):
        made = []

        def build(masked):
            self.assertTrue(masked)
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w") as archive:
                archive.writestr("test.txt", "hostname synthetic-test")
            stream.seek(0)
            made.append(stream)
            return stream, 1

        user = SimpleNamespace(is_active=True, is_authenticated=True,
                               has_role=lambda role: role in {"viewer", "operator"})
        statuses = []

        class Handler(WSGIHandler):
            def load_middleware(self, *args, **kwargs):
                pass

            def get_response(self, request):
                request.user = user
                return views.download_all(request)

        def request():
            env = RequestFactory().get("/api/download-all").environ
            env["wsgi.file_wrapper"] = ReadOnlyFileBasedBuffer
            return Handler()(env, lambda status, headers: statuses.append(status))

        with patch.object(views, "_ZIP_SEM", threading.BoundedSemaphore(2)), \
                patch.object(views.backups_uc, "zip_all", side_effect=build), \
                patch.object(views, "record_audit", Mock()):
            first, second = request(), request()
            self.addCleanup(first.close)
            self.addCleanup(second.close)
            self.assertIsInstance(first, ReadOnlyFileBasedBuffer)
            self.assertEqual(statuses, ["200 OK", "200 OK"])
            with zipfile.ZipFile(made[0]) as archive:
                self.assertEqual(archive.read("test.txt"), b"hostname synthetic-test")
            busy = request()
            self.addCleanup(busy.close)
            self.assertTrue(statuses[-1].startswith("503"))
            self.assertEqual(len(made), 2)
            # WSGI closes the file wrapper on either a completed transfer or an interrupted one.
            first.close()
            first.close()
            self.assertTrue(made[0].closed)
            third = request()
            self.addCleanup(third.close)
            self.assertEqual(statuses[-1], "200 OK")
            self.assertEqual(len(made), 3)
            again = request()
            self.addCleanup(again.close)
            self.assertTrue(statuses[-1].startswith("503"))
            second.close()
            third.close()
            self.assertTrue(all(stream.closed for stream in made))
