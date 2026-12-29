// One small file per ecosystem, written the way its tool writes it: some
// packages have advisories, some do not. Hashes are left out or zeroed.

const block = (pairs, write) => pairs.map((pair) => write(...pair)).join('\n');
const ZEROS = '0'.repeat(43);

export const SAMPLES = {
  npm: {
    file: 'package-lock.json',
    text: JSON.stringify(
      {
        lockfileVersion: 3,
        packages: Object.fromEntries(
          [['axios', '1.6.0'], ['express', '4.17.1'], ['is-number', '7.0.0'], ['lodash', '4.17.20'], ['minimist', '1.2.5'], ['object-assign', '4.1.1']]
            .map(([name, version]) => [`node_modules/${name}`, { version }]),
        ),
      },
      null,
      2,
    ),
  },
  pypi: {
    file: 'requirements.txt',
    text: 'django==3.2\njinja2==2.11.2\npillow==8.0.0\nrequests==2.25.0\nsix==1.16.0\ntyping-extensions==4.12.2\n',
  },
  golang: {
    file: 'go.sum',
    text: block(
      [['github.com/gin-gonic/gin', '1.7.0'], ['github.com/golang-jwt/jwt/v4', '4.5.0'], ['github.com/pkg/errors', '0.9.1'], ['golang.org/x/net', '0.7.0'], ['golang.org/x/text', '0.3.5']],
      (name, version) => `${name} v${version} h1:${ZEROS}=\n${name} v${version}/go.mod h1:${ZEROS}=`,
    ),
  },
  cargo: {
    file: 'Cargo.lock',
    text:
      'version = 4\n\n' +
      block(
        [['hyper', '0.14.10'], ['itoa', '1.0.11'], ['openssl', '0.10.50'], ['time', '0.1.45'], ['tokio', '1.18.0']],
        (name, version) => `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`,
      ),
  },
  gem: {
    file: 'Gemfile.lock',
    text: `GEM
  remote: https://rubygems.org/
  specs:
    mini_portile2 (2.8.0)
    nokogiri (1.13.3)
      mini_portile2 (~> 2.8.0)
      racc (~> 1.4)
    puma (5.6.2)
    racc (1.6.0)
    rack (2.2.3)
    rexml (3.2.5)

PLATFORMS
  ruby

DEPENDENCIES
  nokogiri
  puma
  rack
  rexml

BUNDLED WITH
   2.3.7
`,
  },
  composer: {
    file: 'composer.lock',
    text: JSON.stringify(
      {
        packages: [
          { name: 'guzzlehttp/guzzle', version: '7.4.0' },
          { name: 'guzzlehttp/psr7', version: '2.1.0' },
          { name: 'psr/log', version: '3.0.0' },
          { name: 'symfony/http-kernel', version: 'v5.4.0' },
          { name: 'twig/twig', version: 'v3.3.7' },
        ],
        'packages-dev': [{ name: 'phpunit/phpunit', version: '9.5.10' }],
      },
      null,
      2,
    ),
  },
  maven: {
    file: 'pom.xml',
    text: `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>

  <properties>
    <log4j.version>2.14.1</log4j.version>
  </properties>

  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>\${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.13.0</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>1.7.36</version>
    </dependency>
  </dependencies>
</project>
`,
  },
  nuget: {
    file: 'packages.lock.json',
    text: JSON.stringify(
      {
        version: 1,
        dependencies: {
          'net8.0': {
            'Newtonsoft.Json': { type: 'Direct', requested: '[12.0.3, )', resolved: '12.0.3' },
            'Serilog': { type: 'Direct', requested: '[3.1.1, )', resolved: '3.1.1' },
            'SixLabors.ImageSharp': { type: 'Direct', requested: '[2.1.3, )', resolved: '2.1.3' },
            'System.Text.Json': { type: 'Transitive', resolved: '8.0.0' },
          },
        },
      },
      null,
      2,
    ),
  },
  pub: {
    file: 'pubspec.lock',
    text:
      'packages:\n' +
      block(
        [['archive', '3.3.0'], ['dio', '4.0.6'], ['http', '0.13.1'], ['path', '1.8.3']],
        (name, version) => `  ${name}:
    dependency: "direct main"
    description:
      name: ${name}
      url: "https://pub.dev"
    source: hosted
    version: "${version}"`,
      ) +
      '\nsdks:\n  dart: ">=3.0.0 <4.0.0"\n',
  },
  hex: {
    file: 'mix.lock',
    text: `%{
${block(
  [['jason', '1.4.1'], ['phoenix', '1.6.10'], ['plug', '1.13.6'], ['telemetry', '1.2.1']],
  (name, version) => `  "${name}": {:hex, :${name}, "${version}", "", [:mix], [], "hexpm", ""},`,
)}
}
`,
  },
  swift: {
    file: 'Package.resolved',
    text: JSON.stringify(
      {
        pins: [['apple/swift-log', '1.5.3'], ['apple/swift-nio-http2', '1.19.0'], ['grpc/grpc-swift', '1.7.0'], ['vapor/vapor', '4.55.0']].map(([repository, version]) => ({
          identity: repository.split('/')[1],
          kind: 'remoteSourceControl',
          location: `https://github.com/${repository}.git`,
          state: { version },
        })),
        version: 2,
      },
      null,
      2,
    ),
  },
  githubactions: {
    file: '.github/workflows/ci.yml',
    text: `name: CI
on: pull_request

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4.2.2
      - uses: actions/setup-node@v4.1.0
      - uses: tj-actions/changed-files@v45.0.7
      - uses: aquasecurity/trivy-action@0.28.0
      - uses: docker/login-action@v3
`,
  },
};
