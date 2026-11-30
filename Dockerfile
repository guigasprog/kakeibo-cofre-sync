FROM node:20-alpine
WORKDIR /app
COPY package.json server.js ./
COPY tools ./tools
COPY public ./public
ENV HOST=0.0.0.0 PORT=8787 DATA_DIR=/data
VOLUME /data
USER node
EXPOSE 8787
CMD ["node", "server.js"]
