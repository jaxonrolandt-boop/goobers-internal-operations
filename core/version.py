"""Which version of the bot this is.

MAJOR.MINOR.PATCH. Every update raises it -- a new feature raises MINOR,
fixes alone raise PATCH -- and comes with an entry at the top of
CHANGELOG.md headed with the same number. smoke_test.py checks the two
agree, and the script that builds an update will not build one whose log is
missing.

The panel's top bar, the owner window, /ping and the updater all show it.
"""
VERSION = "1.5.0"
