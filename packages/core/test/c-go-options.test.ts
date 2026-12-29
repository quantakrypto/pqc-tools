import assert from "node:assert/strict";
import { test } from "node:test";
import { detectFile, detectors } from "../src/scan.js";
import { defaultRegistry } from "../src/registry.js";

function run(file: string, content: string, config = true) {
  return detectFile(file, content, detectors, { source: true, config, deps: false });
}
function curves(code: string) {
  return run("options.c", code)
    .filter((f) => f.ruleId === "c-evp-keygen")
    .map((f) => f.algorithm);
}

const wrapper = `
static EVP_PKEY *provision(const int choice) {
  EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_id(
    choice, NULL);
  EVP_PKEY *key = NULL;
  EVP_PKEY_keygen(context, &key);
  return key;
}
`;

test("OpenSSL contexts preserve explicit RSA and DH families while generic EC remains ambiguous", () => {
  for (const [type, family] of [
    ["RSA", "RSA"],
    ["DH", "DH"],
    ["EC", "unknown"],
    ["RSA_PSS", "unknown"],
  ]) {
    assert.deepEqual(
      curves(
        `void f(void){ EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_${type}, NULL); EVP_PKEY_keygen(ctx, &k); }`,
      ),
      [family],
    );
  }
});
test("C resolves only options reaching the actual EVP context, including an indirect conditional", () => {
  const code = `
#define ALTERNATE (EVP_PKEY_X448)
static const int DEFAULT_KIND = EVP_PKEY_X25519;
${wrapper}
EVP_PKEY *select_key(int prefer_alt) {
  const int selected = prefer_alt ? ALTERNATE : DEFAULT_KIND;
  return provision(selected);
}
`;
  const hits = run("keys.cpp", code);
  assert.deepEqual(hits.map((f) => f.algorithm).sort(), ["X25519", "X448"]);
  assert.ok(hits.every((f) => f.ruleId === "c-evp-keygen" && f.hndl && f.confidence === "medium"));
  assert.ok(hits.every((f) => code.split("\n")[f.location.line - 1].includes("EVP_PKEY_keygen(")));
});

test("identical static C choices collapse without adding a generic duplicate", () => {
  assert.deepEqual(
    curves(
      wrapper +
        `
void use(void){
  int opt = ready ? EVP_PKEY_X448 : EVP_PKEY_X448;
  provision(opt);
  provision(EVP_PKEY_X448);
}
`,
    ),
    ["X448"],
  );
  assert.deepEqual(
    curves(`
void one(void) { EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL); EVP_PKEY_keygen(ctx, &k); }
void two(void) { EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X448, NULL); EVP_PKEY_keygen(ctx, &k); }
`),
    ["X25519", "X448"],
  );
});

test("dynamic, reassigned and unrelated C options retain a single unknown keygen", () => {
  for (const setup of [
    "void f(int id){ provision(id); }",
    "void f(void){ int opt=EVP_PKEY_X25519; if(flag){ opt=other(); } provision(opt); }",
    "void f(void){ obj.opt=EVP_PKEY_X25519; provision(opt); }",
    "void f(int id){ provision(id ? EVP_PKEY_X448 : get_type()); }",
    "void f(void){ int x=EVP_PKEY_X448; x=other(); provision(x); }",
    "void f(void){ int x=EVP_PKEY_X448; } void g(int x){ provision(x); }",
    "void f(void){ int other=EVP_PKEY_X448; unrelated(other); }",
    "/* provision(EVP_PKEY_X448); */",
    'const char *docs="provision(EVP_PKEY_X448)";',
    "#define A EVP_PKEY_X25519\n#undef A\n#define A EVP_PKEY_X448\nvoid f(void){provision(A);}",
  ])
    assert.deepEqual(curves(wrapper + setup), ["unknown"], setup);
  assert.deepEqual(
    curves(`
void f(void){
  EVP_PKEY_CTX *a = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  EVP_PKEY_keygen(b, &key);
}`),
    ["unknown"],
  );
  assert.deepEqual(
    curves('// EVP_PKEY_keygen(ctx, &k);\nconst char *docs="EVP_PKEY_keygen(ctx, &k)";'),
    [],
  );
});

const sshImport = 'import remote "golang.org/x/crypto/ssh"\n';
function ssh(code: string, config = true) {
  return run("client.go", code, config).filter((f) => f.ruleId === "ssh-public-key");
}

test("Go resolves signer usage and a typed host-key preference list as two separate SSH observations", () => {
  const code =
    sshImport +
    `
var choices=append(
  []string{remote.KeyAlgoRSA, remote.KeyAlgoECDSA256},
  remote.KeyAlgoED25519,
)
func connect(key []byte) {
  signer, _ := remote.ParsePrivateKey(key)
  _ = remote.ClientConfig{
    Auth: []remote.AuthMethod{remote.PublicKeys(signer)},
    HostKeyAlgorithms: choices,
  }
}
`;
  const hits = ssh(code);
  assert.equal(hits.length, 2);
  const [signer, list] = hits;
  assert.match(signer.title, /signer/i);
  assert.match(list.message, /RSA, ECDSA, EdDSA/);
  assert.ok(
    hits.every(
      (f) => f.algorithm === "unknown" && f.category === "signature" && !f.hndl && f.sensitive,
    ),
  );
  assert.equal(signer.location.line, 8);
  assert.equal(list.location.line, 11);
  assert.equal(defaultRegistry.forRule("ssh-public-key")?.detector.id, "ssh-cert");
  assert.deepEqual(ssh(code, false), []);
});

test("Go default and dot imports, single-family preferences and passphrase parsing", () => {
  const code = `import "golang.org/x/crypto/ssh"
func client(input []byte) {
  ssh.ParsePrivateKeyWithPassphrase(input, secret)
  _ = ssh.ClientConfig{HostKeyAlgorithms:[]string{ssh.KeyAlgoRSASHA256,ssh.KeyAlgoRSASHA512}}
}`;
  assert.deepEqual(
    ssh(code).map((f) => f.algorithm),
    ["unknown", "RSA"],
  );
  const dot = code.replace('import "', 'import . "').replaceAll("ssh.", "");
  assert.deepEqual(
    ssh(dot).map((f) => f.algorithm),
    ["unknown", "RSA"],
  );
  assert.equal(
    ssh(
      sshImport +
        "func f(){_ = remote.ClientConfig{HostKeyAlgorithms: []string{remote.KeyAlgoED25519}}}",
    )[0]?.algorithm,
    "EdDSA",
  );
});

test("Go SSH names in prose, inactive imports, unrelated receivers and arbitrary constants are ignored", () => {
  for (const code of [
    'import remote "example.invalid/ssh"\nremote.ParsePrivateKey(key)',
    '// import remote "golang.org/x/crypto/ssh"\nremote.ParsePrivateKey(key)',
    'import _ "golang.org/x/crypto/ssh"\nssh.ParsePrivateKey(key)',
    sshImport +
      "// remote.ParsePrivateKey(example)\n/*remote.ClientConfig{HostKeyAlgorithms: []string{remote.KeyAlgoRSA}}*/",
    sshImport + 'var prose = "remote.ParsePrivateKey(key)"',
    sshImport + "var prose = `remote.ClientConfig{HostKeyAlgorithms: []string{remote.KeyAlgoRSA}}`",
    sshImport + "func f(){remote := localProvider();remote.ParsePrivateKey(key)}",
    sshImport + "func f(remote provider){remote.ParsePrivateKey(key)}",
    sshImport + "func f(remote *provider){remote.ParsePrivateKey(key)}",
    sshImport + "func f(){app.remote.ParsePrivateKey(key)}",
    sshImport + "var algos = []string{remote.KeyAlgoRSA,remote.KeyAlgoED25519}",
    sshImport + "var cfg = other.ClientConfig{HostKeyAlgorithms: []string{remote.KeyAlgoRSA}}",
    sshImport + "var cfg = remote.ClientConfig{HostKeyAlgorithms: []string{other.KeyAlgoRSA}}",
    sshImport + "var cfg = remote.ClientConfig{HostKeyAlgorithms: []string{remote.KeyAlgoRSAMock}}",
    sshImport + "var cfg = remote.ClientConfig{HostKeyAlgorithms: []string{remote.KeyAlgoRSA}[:0]}",
    sshImport +
      "func f(){ xs:=[]string{remote.KeyAlgoRSA}; xs=load(); _=remote.ClientConfig{HostKeyAlgorithms:xs} }",
  ])
    assert.deepEqual(ssh(code), [], code);
});

function x509(code: string) {
  return run("keys.go", code)
    .filter((f) => f.ruleId === "go-x509-parse")
    .map((f) => f.algorithm);
}

test("Go x509 key methods select exactly one declared family per operation", () => {
  const methods = [
    "ParsePKCS1PrivateKey",
    "ParsePKCS1PublicKey",
    "MarshalPKCS1PrivateKey",
    "MarshalPKCS1PublicKey",
    "ParseECPrivateKey",
    "MarshalECPrivateKey",
  ];
  for (const [spec, prefix] of [
    ["", "x509."],
    ["keys ", "keys."],
    [". ", ""],
  ]) {
    const code =
      "import " +
      spec +
      '"crypto/x509"\n' +
      methods.map((method) => prefix + method + "(input)").join("\n");
    assert.deepEqual(x509(code), ["RSA", "RSA", "RSA", "RSA", "ECDSA", "ECDSA"], code);
  }
  assert.deepEqual(x509("parse := x509.ParsePKCS1PrivateKey"), ["RSA"]);
});

test("Go x509 general key and certificate formats keep the algorithm unresolved", () => {
  const methods = [
    "ParsePKCS8PrivateKey",
    "MarshalPKCS8PrivateKey",
    "ParsePKIXPublicKey",
    "MarshalPKIXPublicKey",
    "ParseCertificate",
    "ParseCertificates",
    "ParseCertificateRequest",
    "CreateCertificate",
    "CreateCertificateRequest",
  ];
  for (const method of methods)
    assert.deepEqual(x509("x509." + method + "(input)"), ["unknown"], method);
});

test("Go x509 excludes other providers, lookalikes, comments and strings", () => {
  for (const code of [
    'import "example.invalid/x509"\nx509.ParsePKCS1PrivateKey(key)',
    'import cert "crypto/x509"\nx509.ParsePKCS1PrivateKey(key)',
    'import cert "crypto/x509"\nfunc f(cert *Provider){cert.ParseECPrivateKey(key)}',
    "func f(){x509:=localProvider();x509.ParsePKCS1PrivateKey(key)}",
    "other.x509.ParseECPrivateKey(key)",
    "x509.ParseECPrivateKeyExample(key)",
    "// x509.ParsePKCS1PrivateKey(key)",
    'const docs = "x509.MarshalPKCS1PublicKey(key)"',
    "const docs = \x60x509.MarshalECPrivateKey(key)\x60",
  ])
    assert.deepEqual(x509(code), [], code);
});
