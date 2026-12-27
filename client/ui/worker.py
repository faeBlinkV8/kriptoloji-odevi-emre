"""
Uzun süren işlemleri (PBKDF2 ≈ 2,6 sn, RSA anahtar üretimi, ağ istekleri)
arka plan iş parçacığında çalıştırır; böylece pencere donmaz.

Sonuç ya da hata, Qt sinyalleriyle ana (arayüz) iş parçacığına iletilir.
Arayüz bileşenleri yalnızca ana iş parçacığından değiştirilebilir.
"""

from PyQt6.QtCore import QObject, QRunnable, QThreadPool, pyqtSignal

from crypto.modes import DecryptionError

from ..api_client import ApiError
from ..chat_session import SecurityError
from ..trust_store import TrustStoreError


class _TaskSignals(QObject):
    succeeded = pyqtSignal(object)
    failed = pyqtSignal(object)


class _Task(QRunnable):

    def __init__(self, fn, args) -> None:
        super().__init__()
        self.fn = fn
        self.args = args
        self.signals = _TaskSignals()

    def run(self) -> None:  # arka plan iş parçacığında çalışır
        try:
            result = self.fn(*self.args)
        except Exception as exc:  # hata arayüze iletilir
            self.signals.failed.emit(exc)
        else:
            self.signals.succeeded.emit(result)


# Sinyaller teslim edilene kadar görev nesneleri çöp toplayıcıdan korunur.
_running: set[_Task] = set()


def run_task(pool: QThreadPool, fn, *args, on_success=None, on_error=None) -> None:
    """fn(*args)'ı arka planda çalıştırır; bitince on_success(sonuç) ya da on_error(hata) çağrılır."""
    task = _Task(fn, args)
    task.setAutoDelete(False)
    _running.add(task)

    def done_ok(result):
        _running.discard(task)
        if on_success:
            on_success(result)

    def done_err(exc):
        _running.discard(task)
        if on_error:
            on_error(exc)

    task.signals.succeeded.connect(done_ok)
    task.signals.failed.connect(done_err)
    pool.start(task)


def describe_error(exc: Exception) -> str:
    """Hatayı kullanıcıya gösterilecek Türkçe metne çevirir."""
    if isinstance(exc, ApiError):
        return exc.message
    if isinstance(exc, (SecurityError, TrustStoreError)):
        return str(exc)
    if isinstance(exc, DecryptionError):
        return "Şifre çözülemedi: veri bozuk ya da anahtar yanlış."
    return f"Beklenmeyen hata: {exc}"
