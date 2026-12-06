FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY examples ./examples
RUN cargo build --release --locked --bin sluice --example token

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/sluice /usr/local/bin/sluice
COPY --from=build /src/target/release/examples/token /usr/local/bin/sluice-token
COPY sluice.example.toml /etc/sluice/sluice.toml
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/sluice"]
CMD ["/etc/sluice/sluice.toml"]
