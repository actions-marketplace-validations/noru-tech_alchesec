export function toRelativePath(rootDir: string, filePath: string): string {
  const normRoot = rootDir.replace(/\\/g, "/").replace(/\/+$/, "");
  const normFile = filePath.replace(/\\/g, "/");
  if (!normRoot || normRoot === ".") {
    return normFile.replace(/^\.\//, "");
  }
  if (normFile.startsWith(`${normRoot}/`)) {
    return normFile.slice(normRoot.length + 1);
  }
  return normFile;
}
