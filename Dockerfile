# Use Python 3.11+ (required by Maigret >=3.10 and compatible with Social Analyzer)
FROM python:3.11-slim

# Set environment variables
ENV HOST=0.0.0.0
ENV PORT=7860
ENV SOCIAL_ANALYZER_PORT=7861
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Install system dependencies
RUN apt-get update && apt-get install -y \
    git \
    nodejs \
    npm \
    firefox-esr \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Set up application directory
WORKDIR /app

# Clone and install qeeqbox/social-analyzer
RUN git clone --depth 1 https://github.com/qeeqbox/social-analyzer.git /app/social-analyzer
RUN pip install --no-cache-dir -r /app/social-analyzer/requirements.txt
RUN cd /app/social-analyzer && npm install

# Install Maigret (brings aiohttp as well)
RUN pip install --no-cache-dir maigret

# Copy unified gateway server and entrypoint script
COPY server.py /app/server.py
COPY start.sh /app/start.sh
RUN chmod +x /app/start.sh

# Create a non-root user for security (and HF Spaces compatibility)
RUN useradd -m -u 1000 user \
    && chown -R user:user /app
USER user

# Expose Hugging Face Spaces port
EXPOSE 7860

# Start Social Analyzer (internal) + Unified Gateway with Maigret (public)
CMD ["/app/start.sh"]
