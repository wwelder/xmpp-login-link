# Login Links specification

[`xep-login-link.xml`](xep-login-link.xml) is written in the XMPP Standards
Foundation's XEP format, as a ProtoXEP. It has not been submitted to the XSF.

- Namespace: `urn:xmpp:login-link:0`
- URI querytype: `login` (keys `token`, plus `password` recorded as existing
  practice)
- Ad-hoc command node: `urn:xmpp:login-link:0#create`

It validates against the XSF's `xep.dtd`. To check it, put `xep.dtd` and
`xep.ent` from [xsf/xeps](https://github.com/xsf/xeps) next to it and run:

    xmllint --noout --noent --loaddtd --valid xep-login-link.xml

To render it, build it inside a checkout of xsf/xeps with that repository's
tools.

It is under the MIT licence (`../LICENSES/MIT.txt`).
