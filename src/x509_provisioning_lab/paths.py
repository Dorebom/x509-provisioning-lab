"""Reject links and Windows reparse points, including on Python 3.11."""
import stat

def is_link_or_reparse(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return (stat.S_ISLNK(info.st_mode) or
            bool(getattr(info, "st_file_attributes", 0) & 0x400))
