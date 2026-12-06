class LabError(Exception):
    def __init__(self, code: str, detail: str, status: int = 400):
        super().__init__(f'{code}: {detail}')
        self.code, self.detail, self.status = code, detail, status


def require(ok, code, detail, status=400):
    if not ok:
        raise LabError(code, detail, status)
