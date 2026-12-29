// This parser belongs to the calling application. It reads the supplied
// buffer only. It never loads a tsconfig, imports or project scripts.
import ts from "typescript";
const rule = {
  id: "company-legacy-export",
  title: "Legacy signing API is exported",
  message: "Review the legacy signing API before exposing it to callers.",
  category: "signature",
  severity: "medium",
  confidence: "high",
  hndl: false,
};

/** @type {import("@quantakrypto/core").DetectorPlugin} */
export const legacyExports = {
  id: "company-api-review",
  revision: `1.0.0-ts-${ts.version}`,
  scope: "source",
  extensions: [".ts"],
  rules: [rule],
  *find({ file, content }) {
    const source = ts.createSourceFile(file, content, ts.ScriptTarget.Latest);
    for (const item of source.statements) {
      if (
        !ts.isExportDeclaration(item) ||
        item.isTypeOnly ||
        !item.exportClause ||
        !ts.isNamedExports(item.exportClause)
      )
        continue;
      if (
        !item.moduleSpecifier ||
        !ts.isStringLiteral(item.moduleSpecifier) ||
        item.moduleSpecifier.text !== "@company/legacy"
      )
        continue;
      for (const specifier of item.exportClause.elements) {
        const name = specifier.propertyName ?? specifier.name;
        if (!specifier.isTypeOnly && name.text === "sign")
          yield {
            ruleId: rule.id,
            index: name.getStart(source),
            matchLength: name.getWidth(source),
          };
      }
    }
  },
};
