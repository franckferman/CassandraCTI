FROM python:3.12-slim
WORKDIR /app
# Copy the source before installing: the package version is read dynamically
# from cassandra_cti/__init__.py at build time, so the module must be present.
COPY . /app
RUN pip install --upgrade pip && pip install .
ENV CTI_CONNECTORS=/config/connectors.yaml
ENV PYTHONUNBUFFERED=1
CMD ["cassandra", "run", "--config", "/config/config.yaml"]


