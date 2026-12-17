#!/usr/bin/env bash

# This script's purpose is to verify that the Maven POM generated for the Android release artifact
# declares the Kotlin stdlib dependency the AAR needs at runtime. It renders pom-template.xml the
# same way ci/package_android_release.sh does and checks the result.

set -euo pipefail

version=$(grep -m 1 "version = " android-release-support/Cargo.toml | tr -d "version= " | tr -d '"')

kotlin_version=$(sed -n 's/^kotlin = "\(.*\)"$/\1/p' android/gradle/libraries.versions.toml | head -n 1)
if [ -z "$kotlin_version" ]; then
  echo "Could not determine the Kotlin version from android/gradle/libraries.versions.toml" >&2
  exit 1
fi

pom_file=$(mktemp)
trap 'rm -f "$pom_file" "$pom_file.bak"' EXIT

cp android-release-support/pom-template.xml "$pom_file"

sed -i.bak "s/\$VERSION/$version/" "$pom_file"
sed -i.bak "s/\$KOTLIN_VERSION/$kotlin_version/" "$pom_file"
rm -f "$pom_file.bak"

if ! grep -qF '<artifactId>kotlin-stdlib-jdk7</artifactId>' "$pom_file"; then
  echo "FAIL: rendered POM does not declare kotlin-stdlib-jdk7" >&2
  exit 1
fi

if ! grep -qF "<version>$kotlin_version</version>" "$pom_file"; then
  echo "FAIL: rendered POM does not pin kotlin-stdlib-jdk7 to $kotlin_version" >&2
  exit 1
fi

if grep -qF '$' "$pom_file"; then
  echo "FAIL: rendered POM still contains unsubstituted placeholders:" >&2
  grep -nF '$' "$pom_file" >&2
  exit 1
fi

echo "ok: rendered POM declares kotlin-stdlib-jdk7 $kotlin_version"
