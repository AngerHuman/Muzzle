FROM golang:1.27-alpine

# garble applies linker patches with git.
RUN apk add --no-cache git

# Pin is intentionally "latest" for the research bench; record the resulting
# version in the bench output if reproducibility matters.
RUN go install mvdan.cc/garble@v0.18.0
