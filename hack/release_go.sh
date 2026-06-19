#!/bin/sh

set -euo

PACKAGE_UPLOAD_URL=${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/packages/generic/${CI_PROJECT_NAME}/${CI_COMMIT_TAG}

# Move SBOM files to dist dir to be uploaded.
mv sbom.* ./dist/

for file in ./dist/*; do
  
  if [ -f "${file}" ]; then
    
    filename=$(basename "${file}")

    echo "Uploading ${filename}..."

    curl --header "JOB-TOKEN: ${CI_JOB_TOKEN}" \
         --upload-file "${file}" \
         "${PACKAGE_UPLOAD_URL}/${filename}"
    
    echo "File ${filename} uploaded successfully."
  
  fi

done
