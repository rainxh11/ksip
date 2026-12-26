FROM dart:3.10.7@sha256:1145610ae62ba69acf88af40b3bae53768709338b5b219a580206f823e62d755
WORKDIR /sdk
COPY pubspec.yaml pubspec.lock ./
RUN dart pub get --enforce-lockfile
COPY lib ./lib
COPY example ./example
COPY test ./test
ENTRYPOINT ["dart", "compile", "js", "-O2", "--no-source-maps", "-o", "/out/policy.js", "/src/example/main.dart"]
