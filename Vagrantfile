# Three Linux machines, one per tier, like the original school lab:
#   sd-directory  192.168.56.10  OpenLDAP
#   sd-broker     192.168.56.11  RabbitMQ
#   sd-app        192.168.56.12  CA worker + web + Caddy (https://192.168.56.12)
#
#   python3 scripts/bootstrap.py --public-host 192.168.56.12
#   vagrant up

NODES = {
  "directory" => { ip: "192.168.56.10", memory: 768 },
  "broker"    => { ip: "192.168.56.11", memory: 1024 },
  "app"       => { ip: "192.168.56.12", memory: 1536 },
}

Vagrant.configure("2") do |config|
  config.vm.box = "bento/ubuntu-24.04"

  NODES.each do |name, opts|
    config.vm.define name do |node|
      node.vm.hostname = "sd-#{name}"
      node.vm.network "private_network", ip: opts[:ip]
      node.vm.provider "virtualbox" do |vb|
        vb.name = "securediscord-#{name}"
        vb.memory = opts[:memory]
        vb.cpus = 1
      end
      node.vm.provision "shell", path: "deploy/multi-host/provision.sh", args: [name]
    end
  end
end
