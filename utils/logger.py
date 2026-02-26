import logging
import os
import sys

def setup_logging(log_filename='OfficeRecon.log'):
    """
    Sets up logging configuration.

    The log file location is determined in the following order:
    1. OFFICERECON_LOG_DIR environment variable (directory + default filename)
    2. User's home directory (default filename)

    Args:
        log_filename (str): The name of the log file. Defaults to 'OfficeRecon.log'.
    """

    # Determine the directory for the log file
    log_dir = os.environ.get('OFFICERECON_LOG_DIR')

    if not log_dir:
        # Default to user's home directory
        log_dir = os.path.expanduser('~')

    # Construct the full path
    log_path = os.path.join(log_dir, log_filename)

    # Ensure the directory exists (in case env var points to non-existent dir)
    if log_dir and not os.path.exists(log_dir):
        try:
            os.makedirs(log_dir, exist_ok=True)
        except OSError:
            # Fallback to current working directory if creation fails
            log_dir = os.getcwd()
            log_path = os.path.join(log_dir, log_filename)

    handlers = []

    # File Handler
    try:
        file_handler = logging.FileHandler(log_path)
        file_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
        handlers.append(file_handler)
    except (OSError, PermissionError) as e:
        sys.stderr.write(f"Warning: Could not set up file logging at {log_path}: {e}\n")

    # Console Handler fallback (if no file handler) or if desired for debugging
    # The original code only had file logging.
    # We add console logging if file logging fails to ensure visibility.
    if not handlers:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
        handlers.append(console_handler)

    # Configure root logger
    # Remove existing handlers to avoid duplication if called multiple times (though not expected)
    root = logging.getLogger()
    if root.handlers:
        for handler in root.handlers[:]:
            root.removeHandler(handler)

    logging.basicConfig(
        level=logging.INFO,
        handlers=handlers
    )

    if handlers and isinstance(handlers[0], logging.FileHandler):
        logging.info(f"Logging initialized at {log_path}")
