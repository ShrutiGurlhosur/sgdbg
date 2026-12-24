---
title: "Adobe-Themed Invoice Maldoc: One Button, One Malicious Link"
date: 2026-12-18
draft: false
category: "malware-analysis"
tags: ["malware-analysis", "maldoc", "pdf", "phishing", "invoice-lure", "t1204.001", "pdf-parser", "qpdf", "exiftool", "remnux"]
summary: "A one-page PDF imitating an Adobe document, with a single clickable button that leads to a zip on a free file host."
tldr: "Adobe-branded invoice lure. No script or exploit found; one link annotation over a Download button points to a hosted zip. The zip returned 404, so the payload was not analyzed."
iocs:
  - type: SHA256
    value: "1f7ffb0a6a58be3ea87b8604e61ea0bc5372cfdeabf8f92efab2371e42e45338"
    note: "PDF sample. Fragile"
  - type: URL
    value: "hxxps://files[.]catbox[.]moe/l12gwe[.]zip"
    note: "Link target. Fragile (taken down)"
  - type: File name
    value: "l12gwe.zip"
    note: "Fragile"
  - type: Lure content
    value: "PAGO DE FACTURA PENDIENTE, code 7416"
    note: "Fragile; wording and code are easily changed"
  - type: Visual pattern
    value: "Adobe banner (2000 x 599) with a 250 x 65 soft-masked Download button"
    note: "More durable; recurrence across a campaign is unconfirmed"
  - type: Structure
    value: "Link annotation in a one-page PDF targeting a file-hosting URL"
    note: "More durable; high false-positive risk on its own"
---

## Summary

The sample is a one-page PDF that imitates an Adobe document. It carries a Spanish heading announcing a pending invoice payment, followed by English text stating that the file is password protected and supplying a code to open it. The only functional element is a link annotation over a red "Download" button, which points to a zip file on a free anonymous file host.

The PDF contains no JavaScript, launch action or embedded file detectable by keyword search. It functions as a delivery stage: its purpose is to persuade the reader to click a link. The hosted file was no longer available (HTTP 404) at the time of analysis, so the payload was not obtained and is not analyzed here.

|Attribute|Value|
|---|---|
|SHA-256|`1f7ffb0a6a58be3ea87b8604e61ea0bc5372cfdeabf8f92efab2371e42e45338`|
|File type|PDF 1.7, not linearized, approx. 241 kB|
|Link target|`hxxps://files[.]catbox[.]moe/l12gwe[.]zip`|
|Lure theme|Pending-invoice payment notice (Spanish heading, English body), Adobe branding|
|Role|Lure / delivery stage|

![The PDF as displayed: Adobe banner, invoice heading, access code and red Download button](lure-page.png)

## Triage

File identification confirms a PDF, version 1.7. Metadata extraction raises a single warning, **Invalid xref table**, and returns no document-information fields (author, producer, dates). A document-information dictionary is present in the file (object 3, see Document metadata), so the fields are not absent. The metadata parser most likely could not reach them through the damaged xref or trailer. This is an inference: the trailer's `/Info` entry was not checked.

## Static analysis

### Object structure

The file contains 12 indirect objects, one xref section, one trailer and one `startxref`.

|Object(s)|Type / role|
|---|---|
|1|Catalog|
|2|Pages|
|4|Page|
|6|Font|
|8|Action (URI)|
|9, 10, 12|Image XObjects|
|3|Document-information dictionary (untyped, as is normal for this dictionary)|
|5|Page content stream (Flate, 368 bytes; decoded below)|
|7|Link annotation|
|11|ICC profile referenced by object 9 (not examined directly)|

A keyword search finds exactly one `/URI` (object 8) and no `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile` or `/ObjStm`. This is a literal keyword match only. PDF names may be written with `#xx` escapes, so the absence of hits does not rule out obfuscated equivalents.

### Link chain

The URI is reachable from the page, not merely present in the file.

1. Object 4 (Page) contains `/Annots [7 0 R]`.
2. Object 7 is a `/Subtype /Link` annotation with `/Border [0 0 0]` (no visible border), `/Rect [36 374.06 186 404.06]` and `/A 8 0 R`.
3. Object 8 is the action: `/S /URI`, with the target stored as a plain literal string.

The target is defanged here:

```
/S /URI
/URI (hxxps://files[.]catbox[.]moe/l12gwe[.]zip)
```

![Object 4, the page, listing annotation 7 and both images](object-4-page.png)

![Object 7, the link annotation pointing to action 8](object-7-link.png)

![Object 8, the URI action holding the zip address](object-8-action.png)

The link rectangle measures roughly 150 × 30 points on an A4 page (595 × 842), consistent with a button-sized region rather than a full-page link. The rectangle matches the position and size of the button image in the page content stream exactly (see below). The annotation carries no `/Type /Annot` entry, so a search by object type does not surface it. A keyword search for `/URI` locates the payload directly, but only following the references from the page confirms the link can be triggered.

### Images

|Object|Dimensions|Properties|Apparent role|
|---|---|---|---|
|9|2000 × 599|RGB, Flate with PNG predictor, ICC profile (object 11)|Adobe banner|
|10|250 × 65|Calibrated RGB, Flate, soft mask in object 12|"Download" button|
|12|250 × 65|DeviceGray, Flate|Soft mask for object 10|

![Extracted Adobe banner image](image-banner.png)

![Extracted Download button image](image-button.png)

The mapping of objects to on-screen elements is confirmed by the page content stream (see below). The soft mask accounts for the button's rounded corners. The button source image is low resolution (250 × 65 pixels).

### Page content stream

Object 5 decodes to plain drawing operators. There are no scripts, forms or hidden operations in it. In order:

|Step|Operation|Detail|
|---|---|---|
|1|Image `/Im1` (object 9)|Drawn at (36, 649.36), 523 × 156.64 pt: the banner across the top of the page. Aspect ratio 3.34, the same as the source image, so it is not distorted|
|2|Text|"Adobe PDF Document", 20 pt|
|3|Text|"PAGO DE FACTURA PENDIENTE", 15 pt|
|4|Line|Horizontal rule across the page at y = 554.43|
|5|Text|Three 12 pt body lines, separated by lines containing a single space|
|6|Image `/Im2` (object 10)|Drawn at (36, 374.06), 150 × 30 pt: the button|
|7|Text|"All rights reserved", 8 pt, near the bottom-left corner|

![Decoded page content stream showing image placements and lure text](content-stream.png)

*Excerpt of the decoded page content stream: image placements and text. Font, positioning and whitespace-only lines omitted.*

Observations:

- The button image is placed at exactly the same coordinates and size as the link `/Rect` (36, 374.06 to 186, 404.06). The clickable area is the button image itself, and the banner has no link over it.
- The button source (250 × 65, aspect 3.85) is drawn at 150 × 30 (aspect 5.0). It is scaled down and flattened vertically, so it is slightly distorted on the page.
- The single-space text lines between paragraphs are typical of a document built with a layout library using empty paragraphs. This is consistent with the iText producer string, though it is a theory, not proof.
- All visible text sits in this one compressed stream. A plain string search of the raw file will not show the lure wording; the streams have to be decoded first.
- Within the objects examined, nothing besides the single link annotation carries an action or a payload.

### Document metadata

Object 3 holds the following fields:

| Field        | Value                                                      |
| ------------ | ---------------------------------------------------------- |
| CreationDate | 2023-07-27 07:23:21, UTC+03:00                             |
| ModDate      | Identical to CreationDate                                  |
| Producer     | iText Core 7.2.5 (AGPL version), ©2000-2023 iText Group NV |

![Object 3 showing creation date, modification date and producer](object-3-metadata.png)

Observations:

- iText is a widely used PDF-generation library. The producer string identifies the tool that wrote the file, not an actor, and the AGPL edition is freely available, so it says nothing about who built the file.
- Information-dictionary fields are self-reported and trivial to change. The dates show when the file claims to have been created, roughly three years before analysis. They do not show when it was used in a campaign.
- Identical creation and modification dates mean the metadata records no later modification. A byte-level edit would not update them, so this does not rule out a post-generation edit.
- The `+03:00` offset reflects the clock setting of the generating system. It is shared by many regions and is not used for attribution here.
- A file written by a PDF library would normally have a valid xref table. That makes a post-generation modification a more plausible explanation for the damaged xref. It is a theory, not a finding.

## Dynamic behavior

The PDF was opened in the Edge built-in PDF viewer on an analysis workstation.

- The Adobe banner is not clickable.
- The red button is clickable. Clicking it attempts to navigate to the URL stored in object 8.

This matches the static structure: the link annotation covers the button region only. No automatic action is present, so pressing the button is the only trigger.

## Lure content

The page content stream contains the following text:

- "Adobe PDF Document" (heading)
- "PAGO DE FACTURA PENDIENTE" (Spanish, approximately "payment of pending invoice")
- "We keep your personal information private and secure."
- "Therefore the file is password protected."
- "Please use the following code to open the file: 7416"
- "All rights reserved" (8 pt footer)

The theme is an unpaid-invoice notice, which applies time pressure. The privacy statement provides a pretext for the access code. Only the heading is in Spanish; the body text is in English. The mixed language is consistent with a quickly assembled template and does not establish the intended audience. No victimology or delivery information was available, so no conclusion is drawn about targeting. The lure is classified as an invoice-payment lure rather than a banking lure: the page does not name a bank or request banking credentials.

A code printed in the lure is consistent with a password-protected archive at the download location, a configuration many scanners cannot open. This is an inference from the lure text only. The archive was not obtained, so whether it is protected, and whether `7416` is its password, is unconfirmed.

## Open questions

- **Invalid xref table.** Two explanations fit the available evidence. The file may have been modified after generation (replacing the URL would shift the offsets of later objects), or the xref may have been damaged deliberately to hinder parsers. Edge opens the file normally, which is consistent with both, since viewers rebuild a damaged xref. The iText producer string and the matching creation and modification dates lean toward the first explanation (a library normally writes a valid xref), but nothing here confirms it.
- **Zip contents.** Not obtained; the URL returned 404 on 2026-12-18.


## External intelligence

The following is not the result of this analysis.

- **VirusTotal URL scan** (report dated 2026-08-06): 3 of 91 vendors flagged the URL as phishing and 2 more as suspicious. The URL already returned 404 at that time. This supports the assessment that the destination was hostile, but the count is low and says nothing about the archive's contents.

![VirusTotal URL report showing 3 of 91 vendors flagging the address](virustotal-url.png)


## ATT&CK mapping

|Technique|Basis|
|---|---|
|T1204.001, User Execution: Malicious Link|The reader must click the button to reach the hosted file|

No technique is mapped for the archive's contents or the delivery method, as neither was observed.

## Indicators

Indicators and their durability are listed in the table at the end of this post.

The domain `catbox.moe` is not listed as an indicator. It is a shared hosting service with substantial legitimate use, so detection on the domain alone would generate false positives. For the same reason no YARA rule is proposed: the only strong string in the file is the host, which does not support a reliable rule.

## Defensive considerations

These observations come from a single sample.

- A PDF whose only visible action is a "Download" button, particularly one imitating a known brand, warrants scrutiny. The branding and the button are the distinguishing features, not any content in the file.
- A document that prints its own access code is a warning sign. Legitimate services do not normally embed the code in the file it unlocks.
- The lure wording is inside a compressed content stream, so detection that searches the raw file bytes for text will not see it. Text-based checks need to decode streams first.
- Proxy and DNS logs showing a `.zip` downloaded from an anonymous file host shortly after a PDF was opened merit analyst review.
- Detection on the hosting domain alone is likely to be noisy. Combining it with another signal, such as a recently opened PDF or an unusual file type, reduces false positives.
- If a user reports clicking the link, investigation should focus on what was downloaded and executed afterward, since the PDF stage does not reveal this.

## Conclusion

The sample is a minimal lure: a borrowed brand, an invoice pretext with a printed access code, and a single link annotation to a hosted zip. It carries no exploit or script, and the link target is stored in clear text. The structural chain from page to annotation to action establishes that the link is functional. The archive could not be retrieved, so the payload and the sample's final purpose remain unconfirmed.
