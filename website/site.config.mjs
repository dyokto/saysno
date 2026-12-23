// Project-specific settings for the docs site. The rest of website/ is the shared
// template from dyokto/.github docs-site/; see site.config.example.mjs there.
export default {
  owner: 'dyokto',
  name: 'saysno',
  license: 'Apache-2.0',
  description:
    'Explains why AWS or Entra refused your federated OIDC token: every trust check, PASS or FAIL, and the fix.',
  tagline: ['AWS said no.', 'saysno says why.'],
  pitch:
    'Give saysno the OIDC token your CI job or pod sent and the AWS IAM trust policy or Entra federated credential it was checked against. It runs every check the provider makes, prints each as PASS or FAIL with expected and actual values, and says what to change. It works offline and sends nothing to AWS or Azure.',
  facts: ['Go', 'one static binary', 'offline', 'Apache-2.0'],
  status: {
    label: 'v1.0.0.',
    text: 'A check saysno cannot evaluate is reported as "cannot evaluate", never as allowed. Flags, exit codes and JSON output follow the stability policy.',
  },
  primaryDoc: { slug: 'usage', label: 'Usage' },
  verify:
    'Each release has a cosign-signed checksums.txt, an SPDX SBOM per archive and SLSA build provenance.',
  pages: [
    { src: 'docs/quickstart.md', slug: 'quickstart' },
    { src: 'README.md', slug: 'overview', title: 'Overview' },
    { src: 'docs/usage.md', slug: 'usage', title: 'Usage', group: 'Guides' },
    { src: 'docs/how-it-decides.md', slug: 'how-it-decides', group: 'Guides' },
    { src: 'SPEC-MAP.md', slug: 'spec-map', title: 'Spec map', group: 'Reference' },
    { src: 'docs/stability.md', slug: 'stability', group: 'Reference' },
    { src: 'CHANGELOG.md', slug: 'changelog', group: 'Project' },
    { src: 'SECURITY.md', slug: 'security', title: 'Security policy', group: 'Project' },
    { src: 'CONTRIBUTING.md', slug: 'contributing', title: 'Contributing', group: 'Project' },
  ],
  quickstart: {
    setup: 'CGO_ENABLED=0 go build -o bin/ .',
    path: ['bin'],
    replace: [[/\bv?\d+\.\d+\.\d+\S*|\bdev\b/g, 'VERSION']],
  },
};
