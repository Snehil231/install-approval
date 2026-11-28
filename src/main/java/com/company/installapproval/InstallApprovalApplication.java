package com.company.installapproval;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class InstallApprovalApplication {
    public static void main(String[] args) {
        SpringApplication.run(InstallApprovalApplication.class, args);
    }
}
