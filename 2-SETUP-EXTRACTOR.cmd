@echo off
setlocal
cd /d "%~dp0"
call "%~dp0windows-settings.cmd"
if not defined FORENXAI_CICFLOWMETER_ROOT set "FORENXAI_CICFLOWMETER_ROOT=C:\Tools\CICFlowMeter\CICFlowMeter-master"
if not defined FORENXAI_MAVEN_EXECUTABLE set "FORENXAI_MAVEN_EXECUTABLE=C:\Tools\apache-maven-3.9.16-bin\apache-maven-3.9.16\bin\mvn.cmd"
if not defined FORENXAI_JNETPCAP_NATIVE_DIR set "FORENXAI_JNETPCAP_NATIVE_DIR=%FORENXAI_CICFLOWMETER_ROOT%\jnetpcap\win\jnetpcap-1.4.r1425"
if not exist "%FORENXAI_CICFLOWMETER_ROOT%\pom.xml" (echo CICFlowMeter pom.xml not found. Check FORENXAI_CICFLOWMETER_ROOT in windows-settings.cmd. & goto :fail)
if not exist "%FORENXAI_MAVEN_EXECUTABLE%" (echo Maven not found. Check FORENXAI_MAVEN_EXECUTABLE in windows-settings.cmd. & goto :fail)
if not exist "%FORENXAI_JNETPCAP_NATIVE_DIR%\jnetpcap.jar" (echo jnetpcap.jar not found. Check FORENXAI_JNETPCAP_NATIVE_DIR in windows-settings.cmd. & goto :fail)
if not exist "%FORENXAI_JNETPCAP_NATIVE_DIR%\jnetpcap.dll" (echo jnetpcap.dll not found. Check FORENXAI_JNETPCAP_NATIVE_DIR in windows-settings.cmd. & goto :fail)
where java >nul 2>&1
if errorlevel 1 (echo Java was not found in PATH. Install a 64-bit JDK 8 and reopen this window. & goto :fail)
where javac >nul 2>&1
if errorlevel 1 (echo Java compiler was not found in PATH. Install a 64-bit JDK 8 and reopen this window. & goto :fail)
echo Checking Java and Maven versions...
java -version
javac -version
call "%FORENXAI_MAVEN_EXECUTABLE%" -version
if errorlevel 1 goto :fail
echo Installing the local jNetPcap library in the Maven repository...
call "%FORENXAI_MAVEN_EXECUTABLE%" -f "%FORENXAI_CICFLOWMETER_ROOT%\pom.xml" install:install-file "-Dfile=%FORENXAI_JNETPCAP_NATIVE_DIR%\jnetpcap.jar" -DgroupId=org.jnetpcap -DartifactId=jnetpcap -Dversion=1.4.1 -Dpackaging=jar
if errorlevel 1 goto :fail
echo Compiling CICFlowMeter. Maven may need to download dependencies...
call "%FORENXAI_MAVEN_EXECUTABLE%" -f "%FORENXAI_CICFLOWMETER_ROOT%\pom.xml" -DskipTests compile
if errorlevel 1 goto :fail
if not exist "%FORENXAI_CICFLOWMETER_ROOT%\target\classes\cic\cs\unb\ca\ifm\Cmd.class" (echo Cmd.class was not produced. Check the CICFlowMeter source and Maven output. & goto :fail)
echo Extractor build completed. Install Npcap and Wireshark, then open 3-START.cmd.
echo This check does not verify feature equivalence or replace a real PCAP test.
pause
exit /b 0
:fail
echo Extractor setup did not finish. Check the messages above and README.txt.
pause
exit /b 1
