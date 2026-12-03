@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 (echo Python launcher not found. Install 64-bit Python 3.12 and rerun this setup. & goto :fail)
py -3.12 -c "import sys, struct; assert sys.version_info[:2] == (3,12) and struct.calcsize('P') == 8" >nul 2>&1
if errorlevel 1 (echo Python 3.12 not found. Install 64-bit Python 3.12 and rerun this setup. & goto :fail)
py -3.12 -m venv backend\.venv
if errorlevel 1 goto :fail
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
if errorlevel 1 goto :fail
backend\.venv\Scripts\python.exe -c "import fastapi,uvicorn,numpy,pandas,sklearn,xgboost,shap,scapy"
if errorlevel 1 goto :fail
echo Checking the installed five-class model and SHAP...
pushd backend
.venv\Scripts\python.exe -c "import numpy as np, shap; from app.services.five_class_bundle import load_five_class_bundle; b=load_five_class_bundle(); x=np.zeros((1,76),dtype=np.float32); p=b['model'].predict_proba(x); e=shap.TreeExplainer(b['model'], feature_perturbation='tree_path_dependent', model_output='raw')(x); assert p.shape==(1,5) and e.values.shape==(1,76,5); print('Model and SHAP checks passed.')"
if errorlevel 1 (popd & goto :fail)
popd
echo.
echo Python setup complete. Install and configure the Windows extraction tools as described in README.txt before analyzing captures.
echo Next configure the Windows extraction tools and open 2-SETUP-EXTRACTOR.cmd.
echo After extractor setup succeeds, open 3-START.cmd.
pause
exit /b 0
:fail
echo.
echo Setup did not finish. Check the error above and README.txt.
pause
exit /b 1
