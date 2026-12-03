FORENXAI — WINDOWS HANDOVER

This folder contains the original WPF interface, a Windows x64 desktop executable, Python backend source and the multiclass model bundle. The executable was built on a Mac and has NOT been run or tested on Windows. It is not a complete installer. It does not contain previous cases, logs, datasets or a Python virtual environment.

FIRST TIME (Windows 10/11 64-bit; internet required)
1. Install 64-bit Python 3.12 with the Python launcher. Run 1-SETUP.cmd to create the Python environment and install backend dependencies.
2. Install the compatible CICFlowMeter v4 source and its Windows jNetPcap native library, a 64-bit Java JDK 8, Apache Maven 3.9, Wireshark (including editcap) and Npcap. These third-party components are NOT included in this folder.
3. Confirm Java and Maven work on the command line. If tool paths differ from the defaults below, edit windows-settings.cmd and uncomment the appropriate lines. The CICFlowMeter source must contain pom.xml; the configured native directory must contain jnetpcap.jar and jnetpcap.dll.
4. Open 2-SETUP-EXTRACTOR.cmd. It installs the local jNetPcap JAR in your Maven repository and compiles CICFlowMeter; Maven may download dependencies. Resolve any reported errors before proceeding.
5. Open 3-START.cmd. Select a PCAP or PCAPNG from the Evidence screen and start the multiclass analysis. For an initial workflow check, select the included FORENXAI-test-capture.pcap. It is a synthetic test capture and is not labeled ground truth or an accuracy test. Windows end-to-end extraction still needs verification on the recipient computer.

Obtain the prerequisites from their official sources:
Python: https://www.python.org/downloads/
CICFlowMeter: https://github.com/ahlashkari/CICFlowMeter
Java 8: https://adoptium.net/temurin/releases/
Maven: https://maven.apache.org/download.cgi
Wireshark: https://www.wireshark.org/download.html
Npcap: https://npcap.com/

The Windows Investigation screen and reports use the multiclass findings. The Reports screen can export PDF and JSON.

Default extractor paths:
C:\Tools\CICFlowMeter\CICFlowMeter-master
C:\Tools\apache-maven-3.9.16-bin\apache-maven-3.9.16\bin\mvn.cmd
C:\Program Files\Wireshark\editcap.exe

The desktop executable includes the Windows .NET runtime and does not require the .NET SDK merely to start. To rebuild the included WPF source, install .NET SDK 10, then run from this folder:
  dotnet publish frontend\FORENXAI.Desktop\FORENXAI.Desktop.csproj -c Release -r win-x64 --self-contained true -o frontend\FORENXAI.Desktop\publish

Keep the folder together and in a writable location. The backend uses local port 8000; close an older FORENXAI backend or any other service on that port. Cases and logs are written under backend by default. Optional Qwen narration is not included; a deterministic fallback is available.

FIVE-CLASS RESEARCH MODEL
The application uses the exploratory five-class adaptive XGBoost model: Benign, DoS, DDoS, Brute Force and Reconnaissance. It uses its saved median imputer and scaler; missing required flow columns stop the analysis. The saved case identifies the model and its artifact hashes. Labels and extraction semantics are not verified; the exploratory performance figures cannot establish performance on independent captures. Matching feature names do not establish parity with the training extractor. Results require investigator review. Windows extraction and the application have not been tested on Windows.

IMPORTANT: Results are research outputs, not proof of an attack. SHAP explains the multiclass model. Packet links are candidate associations; hashes do not establish chain of custody.

Recommendations and investigation:
Reports include candidate-flow references, suggested investigator actions, NIST/MITRE links, priority explanations, and saved investigator decisions. Packet links are candidate matches and require verification. The default recommendations use a curated lookup; optional local RAG requires the Qwen runtime/model and FORENXAI_RAG_ENABLED=1. All supported threat classes have at least one class-related source, although some references cover only a narrow example and require expert review. Generated text must be reviewed. Suricata can also provide signature alerts using a separately installed engine and rules. See the optional Suricata section below for setup and verification limits. The five-class model is exploratory and does not yet satisfy the selected-dataset validation protocol.

SURICATA SIGNATURE DETECTION
Install Suricata 8.0.7 and a compatible rule set separately. Set FORENXAI_SURICATA_ENABLED, FORENXAI_SURICATA_EXECUTABLE and FORENXAI_SURICATA_RULES in windows-settings.cmd, then start with 3-START.cmd. The case report includes alert details and a rule-file hash. Alerts require investigator review. A failed or unavailable scan is not a clean scan. Processing uses an evidence copy and a 60-second time limit. The Windows integration requires verification on a Windows computer.
