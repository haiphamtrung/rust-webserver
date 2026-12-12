# syntax=docker/dockerfile:1
# Build:  docker build -t rust-webserver .
# Chạy:   docker run -p 3000:3000 -e JWT_SECRET=<secret>= rust-webserver

# ---- Stage 1: build --------------------------------------------------------
FROM rust:1-slim AS builder
WORKDIR /app

# Cache dependencies trước (layer tách riêng để đổi code không phải build lại deps)
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release 2>/dev/null; rm -rf src

# Build thật
COPY src ./src
RUN touch src/main.rs && cargo build --release

# ---- Stage 2: runtime --------------------------------------------------------
FROM debian:slim
RUN useradd --system --create-home --uid 10001 appuser
WORKDIR /app

COPY --from=builder /app/target/release/rust-webserver ./rust-webserver
COPY --from=builder /app/public ./public

USER appuser
EXPOSE 3000

# JWT_SECRET nên được đặt khi chạy production (server cảnh báo + fallback dev nếu thiếu)
ENV PORT=3000
CMD ["./rust-webserver"]
