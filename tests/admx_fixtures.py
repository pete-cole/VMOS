"""Made-up Windows policy templates (ADMX and ADML files in a zip) for the tests of vmos/dirtemplates.py. Microsoft's own files are never kept in the repository."""
import io
import zipfile

K = "Software\\Policies\\Test"
NS = 'xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"'


def admx(target, prefix, body, using="", cats="", supported=""):
    return f'''<?xml version="1.0" encoding="utf-8"?>
<policyDefinitions revision="1.0" schemaVersion="1.0" {NS}>
  <policyNamespaces><target prefix="{prefix}" namespace="{target}" />{using}</policyNamespaces>
  <resources minRequiredRevision="1.0" />
  {supported}
  <categories>{cats}</categories>
  <policies>{body}</policies>
</policyDefinitions>'''


def adml(strings: dict, presentations="") -> str:
    rows = "".join(f'<string id="{k}">{v}</string>' for k, v in strings.items())
    return f'''<?xml version="1.0" encoding="utf-8"?>
<policyDefinitionResources revision="1.0" schemaVersion="1.0" {NS}>
  <displayName>x</displayName><description>x</description>
  <resources><stringTable>{rows}</stringTable><presentationTable>{presentations}</presentationTable></resources>
</policyDefinitionResources>'''


BASE = admx("Test.Windows", "windows", "", cats='<category name="System" displayName="$(string.System)" />',
            supported='<supportedOn><definitions><definition name="SUPPORTED_Win10" displayName="$(string.SUP10)" /></definitions></supportedOn>')
BASE_TXT = adml({"System": "System", "SUP10": "At least Windows 10"})

APPS = admx("Test.Apps", "apps", f'''
 <policy name="Toggle" class="Machine" displayName="$(string.Toggle)" explainText="$(string.Toggle_Help)" key="{K}\\Toggle" valueName="Off">
   <parentCategory ref="Sub" /><supportedOn ref="windows:SUPPORTED_Win10" />
 </policy>
 <policy name="Words" class="Machine" displayName="$(string.Words)" explainText="$(string.Toggle_Help)" key="{K}\\Words" valueName="Mode">
   <parentCategory ref="Sub" /><supportedOn ref="windows:SUPPORTED_Win10" />
   <enabledValue><string>on</string></enabledValue><disabledValue><string>off</string></disabledValue>
 </policy>
 <policy name="Drop" class="Machine" displayName="$(string.Drop)" explainText="$(string.Toggle_Help)" key="{K}\\Drop" valueName="Gone">
   <parentCategory ref="Sub" /><supportedOn ref="windows:SUPPORTED_Win10" />
   <enabledValue><decimal value="5" /></enabledValue><disabledValue><delete /></disabledValue>
 </policy>
 <policy name="Pair" class="Machine" displayName="$(string.Pair)" explainText="$(string.Toggle_Help)" key="{K}\\Pair">
   <parentCategory ref="Sub" /><supportedOn ref="windows:SUPPORTED_Win10" />
   <enabledList><item key="{K}\\Pair" valueName="A"><value><decimal value="1" /></value></item><item valueName="B"><value><string>yes</string></value></item></enabledList>
 </policy>
 <policy name="User" class="User" displayName="$(string.User)" explainText="$(string.Toggle_Help)" key="{K}\\User" valueName="Hide">
   <parentCategory ref="Apps" /><supportedOn ref="windows:SUPPORTED_Win10" />
 </policy>
 <policy name="Many" class="Both" displayName="$(string.Many)" explainText="$(string.Many_Help)" presentation="$(presentation.Many)" key="{K}\\Many" valueName="Enabled">
   <parentCategory ref="Apps" /><supportedOn ref="windows:SUPPORTED_Win10" />
   <elements>
     <decimal id="Num" valueName="Num" minValue="1" maxValue="100" />
     <decimal id="NumText" valueName="NumText" storeAsText="true" maxValue="500" />
     <longDecimal id="Big" valueName="Big" minValue="0" maxValue="99999999999" />
     <text id="Name" valueName="Name" required="true" maxLength="10" />
     <text id="Path" valueName="Path" expandable="true" />
     <boolean id="Flag" valueName="Flag"><trueValue><decimal value="7" /></trueValue><falseValue><decimal value="3" /></falseValue>
       <trueList><item key="{K}\\Many" valueName="Extra"><value><decimal value="1" /></value></item></trueList></boolean>
     <enum id="Pick" valueName="Pick">
       <item displayName="$(string.PickA)"><value><decimal value="1" /></value></item>
       <item displayName="$(string.PickB)"><value><string>b</string></value><valueList><item key="{K}\\Many" valueName="Old"><value><delete /></value></item></valueList></item>
     </enum>
     <list id="Names" key="{K}\\Many\\Names" valuePrefix="Item" />
     <list id="Pairs" key="{K}\\Many\\Pairs" additive="true" explicitValue="true" />
     <multiText id="Lines" valueName="Lines" maxStrings="3" />
   </elements>
 </policy>
 <policy name="Hidden" class="Machine" displayName="$(string.Hidden)" explainText="x" key="{K}\\Hidden" valueName="X"><parentCategory ref="Missing" /></policy>''',
            using='<using prefix="windows" namespace="Test.Windows" />',
            cats='<category name="Apps" displayName="$(string.Apps)"><parentCategory ref="windows:System" /></category><category name="Sub" displayName="$(string.Sub)"><parentCategory ref="Apps" /></category>')
APPS_TXT = adml({"Apps": "Test applications", "Sub": "Sub group", "Toggle": "Turn the toggle off", "Toggle_Help": "  Turns it off.\n\n      Second   paragraph. ", "Words": "Set the mode", "Drop": "Drop it",
                 "Pair": "Pair of values", "User": "Hide it for people", "Many": "Many kinds of values", "Many_Help": "Everything at once.", "PickA": "First", "PickB": "Second", "Hidden": "Hidden one"},
                '''<presentation id="Many">
  <text>Read this first.</text>
  <decimalTextBox refId="Num" defaultValue="30">Number of days:</decimalTextBox>
  <decimalTextBox refId="NumText" defaultValue="5">As text:</decimalTextBox>
  <longDecimalTextBox refId="Big" defaultValue="10">A big number:</longDecimalTextBox>
  <textBox refId="Name"><label>Name:</label><defaultValue>abc</defaultValue></textBox>
  <textBox refId="Path"><label>Path:</label><defaultValue>%TEMP%</defaultValue></textBox>
  <checkBox refId="Flag" defaultChecked="true">Switch it on</checkBox>
  <dropdownList refId="Pick" defaultItem="1">Pick one:</dropdownList>
  <listBox refId="Names">Names:</listBox>
  <listBox refId="Pairs">Pairs:</listBox>
  <multiTextBox refId="Lines">Lines:</multiTextBox>
</presentation>''')


def make_zip(extra=None, apps=APPS, apps_txt=APPS_TXT):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("PolicyDefinitions/base.admx", BASE)
        z.writestr("PolicyDefinitions/apps.admx", apps)
        z.writestr("PolicyDefinitions/en-US/base.adml", BASE_TXT)
        z.writestr("PolicyDefinitions/en-US/apps.adml", apps_txt)
        z.writestr("PolicyDefinitions/de-DE/apps.adml", adml({"Apps": "Testanwendungen"}))
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    return buf.getvalue()
