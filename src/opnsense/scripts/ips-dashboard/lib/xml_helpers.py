"""
IPS Dashboard — XML helpers.
Atomic config.xml writer that preserves OPNsense formatting.
"""

import io
import os
import re
import stat
import xml.etree.ElementTree as ET


def safe_write_xml(tree_or_root, path="/conf/config.xml"):
    """Write XML atomically without mangling OPNsense formatting.

    Accepts either an ElementTree or a root Element.
    Writes to a temp file, fsyncs, then renames for atomicity.
    Preserves original file ownership and permissions.
    """
    if isinstance(tree_or_root, ET.ElementTree):
        root = tree_or_root.getroot()
    else:
        root = tree_or_root
    try:
        ET.indent(root)
    except AttributeError:
        pass
    buf = io.StringIO()
    ET.ElementTree(root).write(buf, xml_declaration=True, encoding="unicode")
    content = buf.getvalue()
    content = content.replace(
        "<?xml version='1.0' encoding='utf-8'?>",
        '<?xml version="1.0"?>'
    )
    content = re.sub(r' />', '/>', content)
    tmp = path + ".tmp"
    try:
        orig_stat = os.stat(path)
    except OSError:
        orig_stat = None
    with open(tmp, "w") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    if orig_stat is not None:
        try:
            os.chmod(tmp, stat.S_IMODE(orig_stat.st_mode))
            os.chown(tmp, orig_stat.st_uid, orig_stat.st_gid)
        except OSError:
            pass
    os.rename(tmp, path)
