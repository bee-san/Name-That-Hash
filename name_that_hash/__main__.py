"""python -m name_that_hash: the nth command."""
import sys

from name_that_hash._nth import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], prog_name="python -m name_that_hash"))
