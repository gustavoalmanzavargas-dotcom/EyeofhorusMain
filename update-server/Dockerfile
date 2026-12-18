FROM node:24-alpine
WORKDIR /app
COPY server.mjs cli.mjs package.json ./
RUN mkdir -p /data && chown -R node:node /app /data
USER node
ENV PORT=8919 HOST=0.0.0.0 UPDATE_DATA_DIR=/data
EXPOSE 8919
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8919/health || exit 1
CMD ["node", "server.mjs"]
