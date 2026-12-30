@echo off
cl /nologo /O2 /std:c17 /W4 /WX /fp:precise /c src/sbom_gate_tu.c /Fo:tu.obj
if errorlevel 1 exit /b 1
cl /nologo /O2 /std:c17 /W4 /WX /fp:precise src/bench_sbom.c tu.obj /Fe:bench_sbom.exe
if errorlevel 1 exit /b 1
python verify_sbom_z3.py
if errorlevel 1 exit /b 1
bench_sbom.exe
