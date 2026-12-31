FROM eclipse-temurin:21-jdk@sha256:a23dfdaf46f0fed2a5332565fe504fc02cfe0149ca68f6a58722ab96020cf68d AS build
RUN apt-get update && apt-get install -y --no-install-recommends git unzip && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/android/keyattestation /opt/keyattestation && git -C /opt/keyattestation checkout --detach a933713dc758d7f2d224fe78a9fa77b113bae587
WORKDIR /opt/service
COPY . .
ENV MIKAKI_KEYATTESTATION_CHECKOUT=/opt/keyattestation
RUN ./gradlew --no-daemon installDist
FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
WORKDIR /opt/service
COPY --from=build --chown=root:root /opt/service/build/install/mikaki-android-attestation-verifier ./
COPY --chown=root:root --chmod=0444 policy.production.json ./policy.production.json
USER 10001:10001
ENV BIND_ADDRESS=0.0.0.0 PORT=8080 MIKAKI_ANDROID_POLICY_FILE=/opt/service/policy.production.json
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/${PORT:-8080}"]
ENTRYPOINT ["/opt/service/bin/mikaki-android-attestation-verifier"]
