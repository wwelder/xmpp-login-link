# Login Links specification

[`xep-login-link.xml`](xep-login-link.xml) is a ProtoXEP: a draft in the XMPP
Standards Foundation's XEP format, not yet submitted.

- Namespace: `urn:xmpp:login-link:0`
- URI querytype: `login` (keys `token`, plus `password` recorded as existing
  practice)
- Ad-hoc command node: `urn:xmpp:login-link:0#create`

It validates against the XSF's `xep.dtd`. To check it, put `xep.dtd` and
`xep.ent` from [xsf/xeps](https://github.com/xsf/xeps) next to it and run:

    xmllint --noout --noent --loaddtd --valid xep-login-link.xml

To render it, build it inside a checkout of xsf/xeps with that repository's
tools.

We plan to submit it to the XSF once two independent implementations
interoperate. On submission it is assigned to the XSF under the XSF IPR
Policy. Until then this copy is under the MIT licence
(`../LICENSES/MIT.txt`).
