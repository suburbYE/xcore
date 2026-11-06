@echo off
:: CLI entry point. The Python package lives in core\agent; PYTHONPATH is all
:: this launcher needs, and the rest of the layout lives in xcore.json.
cd /d "%~dp0"
set "PYTHONPATH=%~dp0core\agent"
python -m xchat %*
