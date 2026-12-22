# Environment
- WSL

    `wsl --install Ubuntu`
    
    `sudo apt update && sudo apt upgrade -y`

- Docker

    [Install docker engine in Ubuntu](https://docs.docker.com/engine/install/ubuntu/)

    `sudo docker pull vyaien8/vpwn:24.04`

    ```bashscript=
    #!/bin/bash
    sudo docker run --cap-add=SYS_ADMIN --cap-add=SYS_PTRACE --security-opt seccomp=unconfined --rm -d -t --network host --name pwn -v "/pwn:/pwn:rw" -v "/mnt/c:/mnt/c:rw" -v "/run/WSL:/run/WSL:rw" -v "/tmp/.X11-unix:/tmp/.X11-unix" -v "/init:/init:ro" -e WSL_INTEROP="${WSL_INTEROP}" -e PATH="${PATH}" vyaien8/vpwn:24.04 /bin/zsh
    sudo docker exec -it pwn /bin/zsh
    ```
    `sudo mv vpwn /usr/bin/`
- pip

    Add `--break-system-packages` magic to install package without create venv
    
    For persistence , add  the following script to `/etc/pip.conf`
    ```bashscript=
    [global]
    break-system-packages=true
    ```
     
   



