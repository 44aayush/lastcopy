"""lastcopy: offline blast-radius analysis for AWS data stores and backups."""

__version__ = "0.1.0"

# Never suggest installing "lastcopy" by name: on PyPI that name belongs to an unrelated project.
BOTO3_HINT = (
    "collecting from AWS needs boto3. In the lastcopy source directory, use "
    "`uv run --extra aws lastcopy collect ...`; if you installed lastcopy another way, "
    "add boto3 to the same environment: pip install 'boto3>=1.35'"
)
