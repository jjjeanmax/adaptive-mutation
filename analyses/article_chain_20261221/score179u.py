"""Audit compiled delivery with the identical one-shot receipt criterion."""
from pathlib import Path
import sys
import capture179u as run
from score179t import report, save

TIME = '9798e52a4b3f700dd6a46c1ddf5ca5dd0a685974f9413af796695c8149e67c51'


if __name__ == '__main__':
    save('score179u', report(Path(sys.argv[1]), run, 'times179u', TIME), sys.argv[2:])
