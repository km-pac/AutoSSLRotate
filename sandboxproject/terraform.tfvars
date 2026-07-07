region     = "ap-southeast-1"
account_id = "276594885505"
vpc_id           = "vpc-0020858e7750fd099"
subnet_ids       = ["subnet-05b26d9be6c98c3b0", "subnet-05d7f202b74f37928"]

ami_id           = "ami-093325b7d53d4b7e7"
ec2_sg           = "sg-0a2422ad19b117067"

target01_group_arn = "arn:aws:elasticloadbalancing:ap-southeast-1:276594885505:targetgroup/testtg-01/dc79734fd9d5f03f"
target02_group_arn = "arn:aws:elasticloadbalancing:ap-southeast-1:276594885505:targetgroup/testtg-02/e7a9dcfddfef967a"