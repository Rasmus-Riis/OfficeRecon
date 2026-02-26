import logging
import os
import sys

def setup_logging(log_filename='OfficeRecon.log'):
    """
    Sets up logging configuration.

    The log file is placed in:
    1. The directory specified by OFFICERECON_LOG_DIR environment variable, if set.
    2. The user's home directory (cross-platform).
    """

    # Determine the directory for the log file
    log_dir = os.environ.get('OFFICERECON_LOG_DIR')

    if not log_dir:
        # Default to user's home directory
        log_dir = os.path.expanduser('~')

    # Construct the full path
    log_path = os.path.join(log_dir, log_filename)

    # Ensure the directory exists (in case env var points to non-existent dir)
    if not os.path.exists(log_dir):
        try:
            os.makedirs(log_dir)
        except OSError:
            # Fallback to current working directory if creation fails
            log_dir = os.getcwd()
            log_path = os.path.join(log_dir, log_filename)

    # Configure logging
    # We use a file handler and a stream handler (console)
    # This replaces the simple basicConfig(filename=...) which only logged to file

    handlers = []

    try:
        file_handler = logging.FileHandler(log_path)
        file_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
        handlers.append(file_handler)
    except (OSError, PermissionError) as e:
        print(f"Warning: Could not set up log file at {log_path}: {e}", file=sys.stderr)

    if not handlers:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
        handlers.append(console_handler)

    # Configure root logger
    # Force=True to reconfigure if already configured (Python 3.8+)
    # But we might be on older python. basicConfig doesn't reconfigure by default.
    # We can clear handlers first.
    root = logging.getLogger()
    if root.handlers:
        for handler in root.handlers[:]:
            root.removeHandler(handler)

    logging.basicConfig(
        level=logging.INFO,
        handlers=handlers
    )

    # Log the location for verification
    if handlers and isinstance(handlers[0], logging.FileHandler):
        logging.info(f"Logging initialized at {log_path}")
