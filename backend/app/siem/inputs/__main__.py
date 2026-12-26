import sys

from app.siem.inputs.runner import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
