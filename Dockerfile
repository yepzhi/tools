# Lightweight Python image for Maigret OSINT API (Hugging Face Space)
FROM python:3.11-slim

# Set environment variables
ENV HOST=0.0.0.0
ENV PORT=7860
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Set up application directory
WORKDIR /app

# Install Maigret (includes aiohttp)
RUN pip install --no-cache-dir maigret

# Copy Maigret API server and entrypoint script
COPY server.py /app/server.py
COPY start.sh /app/start.sh
RUN chmod +x /app/start.sh

# Create a non-root user for security (and HF Spaces compatibility)
RUN useradd -m -u 1000 user \
    && chown -R user:user /app
USER user

# Expose Hugging Face Spaces port
EXPOSE 7860

# Start Maigret API server
CMD ["/app/start.sh"]
