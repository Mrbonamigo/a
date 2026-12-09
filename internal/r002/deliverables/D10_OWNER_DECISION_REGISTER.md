# D10 - Owner Decision Register

Status values: `OPEN`, `APPROVED`, `REJECTED`, `DEFERRED`, `SUPERSEDED`. All entries are `OPEN` unless the owner records a decision outside this generated pack.

| ID | Decision | Options | Reversible? | Main trade-off | Required before |
|---|---|---|---|---|---|
| OD-01 | Commercial master brand | retain AIPC commercially; add master brand; endorsed product family | Partly | clarity and trademarkability vs migration/confusion | naming/code/public materials |
| OD-02 | Exact public/hybrid/commercial/private artifact boundary | dossier recommendation; narrower; broader | Partly; disclosure is not fully reversible | ecosystem trust vs exclusivity/IP exposure | any external package |
| OD-03 | License for each approved public artifact | documentation/spec license; permissive code license; source-available; no public release | Disclosure/rights grants may be irreversible | adoption vs control/obligations | publication or recipient delivery |
| OD-04 | Whether any reference code becomes open source | verifier only; verifier+CLI; bounded SDK; broader reference subset; none | Not fully | adoption credibility vs implementation disclosure | P03/P06 public path |
| OD-05 | Governance IR standardization path | vendor-governed spec; open repository; neutral foundation; formal SDO; defer | Hard to reverse after commitment | speed/control vs neutrality/adoption | standards outreach |
| OD-06 | First founding-reviewer thesis | MCP authority; identity-to-authority; proof sufficiency; change governance; conformance | Yes | relevance vs reviewer fit | outreach approval |
| OD-07 | First reviewer shortlist | D08 balanced shortlist; owner-selected subset | Yes | breadth vs trust/confidentiality | any contact |
| OD-08 | Outreach authorization | none; named people only; approved cohort | Yes per future contact, not after disclosure | feedback vs confidentiality/IP timing | external contact |
| OD-09 | First design-partner vertical | agent platform; cybersecurity/identity; regulated enterprise; developer platform | Yes before contract | speed/fit vs evidence burden | P04 delivery |
| OD-10 | First deep integrations | MCP; OIDC/SPIFFE; AuthZEN; OTel/OCSF; A2A; OPA/Cedar/OpenFGA | Yes before implementation | market relevance vs complexity | gap implementation |
| OD-11 | External verifier model | internal separation; partner; customer-held; specialist; threshold | Partly | credibility vs cost/liability | assurance pilot |
| OD-12 | Self-governance custody target | single HSM; M-of-N; multi-org; defer | Partly | resilience/independence vs operational complexity | production custody design |
| OD-13 | Benchmark publication posture | private; named recipient; public reproducible | Yes until disclosure | credibility vs attack/competitive detail | external benchmark claim |
| OD-14 | Canonical public non-goals | approve R002 candidate; revise; keep private | Yes until publication | clarity vs strategic flexibility | public intellectual pack |
| OD-15 | Package signature authority | R001 reference signer; new R002 staging signer; external/corporate signer | Partly | provenance vs custody separation | external delivery |
| OD-16 | P01 Public Intellectual Pack release | remain staged; legal review; approved public | No after release | category formation vs IP/claim risk | publication |
| OD-17 | P02 Reviewer Pack delivery | remain staged; approved named recipient | Per recipient | focused critique vs confidentiality | reviewer session |
| OD-18 | P03 Builder Kit delivery | remain staged; named implementer; public | Not fully | independent implementation vs semantic/IP disclosure | interoperability test |
| OD-19 | P04 Design Partner Pack delivery | remain staged; named partner under contract | Contract-dependent | market proof vs integration/security burden | pilot |
| OD-20 | P05 Security Pack delivery | remain staged; named reviewer under security terms | Contract-dependent | assurance feedback vs threat disclosure | external security review |
| OD-21 | P06 Standards Pack submission | remain staged; approved venue | Not fully | neutrality/adoption vs IPR/governance commitment | standards discussion |
| OD-22 | P07 Buyer Pack delivery | remain staged; named prospect | Per recipient | commercial validation vs claim/disclosure risk | buyer diligence |
| OD-23 | P08 Acquisition/Diligence Pack delivery | remain private; approved acquirer/NDA perimeter | No after disclosure | strategic process vs maximum sensitive exposure | diligence |
| OD-24 | Current strategic valuation process | defer; independent valuation; buyer-specific scenarios | Yes until communicated | signal vs unsupported number risk | valuation claim |

## Decision recording rule

For any decision, record: date; owner; selected option; evidence reviewed; alternatives rejected; reversible and irreversible effects; affected packages; legal/IP/security conditions; effective date; expiry/review date; and superseded decision ID.
