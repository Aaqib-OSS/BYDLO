"""Check that document providers can open and share configurations with MainActivity."""
import xml.etree.ElementTree as ET

android = "{http://schemas.android.com/apk/res/android}"
manifest = ET.parse("apps/bydlo-android/src/main/AndroidManifest.xml")
activity = manifest.find(f"./application/activity[@{android}name='.MainActivity']")
assert activity is not None


def matches(intent, action, mime):
    actions = {a.get(android + "name") for a in intent.findall("action")}
    categories = {c.get(android + "name") for c in intent.findall("category")}
    schemes = {d.get(android + "scheme") for d in intent.findall("data")} - {None}
    types = {d.get(android + "mimeType") for d in intent.findall("data")}
    return (
        "android.intent.action." + action in actions
        and "android.intent.category.DEFAULT" in categories
        and (not schemes or (action == "VIEW" and "content" in schemes))
        and mime in types
    )


for action in ("VIEW", "SEND"):
    for mime in ("application/json", "application/yaml"):
        assert any(matches(f, action, mime) for f in activity.findall("intent-filter")), (action, mime)
