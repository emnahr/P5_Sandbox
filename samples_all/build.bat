@echo off
cd /d "%~dp0"
python -m pip install pyinstaller
for %%S in (benign rotation rename30 tree cmdchild orphan slow idle noise) do python -m PyInstaller --onefile --clean --name %%S samples.py
for %%S in (delete_seeded delete_own slow_drip under_threshold copy_encrypt move_away registry local_network many_children wait_click scheduled_task vm_detect drop_exe append_existing second_run self_delete excluded_folder create50 waits_input other_folder rewrite_existing) do python -m PyInstaller --onefile --clean --name %%S extra.py
dir dist
pause
